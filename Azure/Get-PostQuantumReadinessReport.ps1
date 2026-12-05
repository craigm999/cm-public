<#
.SYNOPSIS
    Post-quantum readiness: how ready your Azure resources and Entra ID tenant are for the move to
    post-quantum cryptography (TLS 1.3, key and certificate strength, VPN / IPsec settings), with
    what to change now and what to plan for.

.DESCRIPTION
    A large enough quantum computer will break the public-key cryptography in use today (RSA,
    elliptic-curve Diffie-Hellman and ECDSA). Symmetric encryption (AES-256) and hashes (SHA-256+)
    stay safe. Two risks follow:

      * "Harvest now, decrypt later": traffic recorded today can be decrypted later, once its key
        exchange (TLS, IPsec) can be broken. The fix is post-quantum key exchange (hybrid ML-KEM),
        which is being added to TLS 1.3 only. So TLS 1.3 everywhere is the first step: a service
        that can't negotiate TLS 1.3 can't get post-quantum protection.
      * Forged signatures and certificates later: RSA / ECC keys and certificates need replacing
        with post-quantum algorithms (ML-DSA) once the platforms support them. NIST's transition
        timeline (NIST IR 8547) deprecates RSA / ECC with 112-bit security (RSA-2048) after 2030
        and disallows all RSA / ECC after 2035.

    This report reads settings only (Reader on the scope; Graph read permissions for Entra) and
    rates each check:

      Urgent       weak today: TLS 1.0 / 1.1 allowed, plain HTTP / non-TLS ports, SHA-1 or
                   RSA < 2048 certificates, IKEv1 or DES / 3DES / MD5 in VPNs, FTP.
      Action       works today but deprecated before quantum-safe replacements arrive: RSA-2048 /
                   P-256-class keys and certificates valid past 2030, TLS policies that can't
                   negotiate TLS 1.3, VPNs on default IPsec policies or weak DH groups.
      Plan         fine today; plan the next step: set a TLS 1.3 minimum where the service offers
                   it, rotate RSA / ECC keys valid past 2035 when post-quantum algorithms arrive.
      Ready        the best the service offers today.
      Not checked  couldn't be read (permission, network or API error), with the reason.

    What it checks:

      TLS (data in transit)
        App Service / Functions   minimum TLS (site and SCM), cipher suite, HTTPS only, FTP state
        Azure SQL / SQL MI        minimal TLS version
        PostgreSQL / MySQL flex   ssl_min_protocol_version / tls_version, require_secure_transport
        Application Gateway       TLS policy (and per-listener SSL profiles), v1 SKU
        Front Door / CDN          custom domain minimum TLS (Standard / Premium and classic)
        Storage                   minimum TLS, secure transfer required
        Redis                     minimum TLS, non-TLS port
        Event Hubs / Service Bus  minimum TLS
        Cosmos DB                 minimal TLS version
        API Management            TLS 1.0 / 1.1 / SSL 3.0 (client and backend), 3DES cipher
        IoT Hub                   minimum TLS
      VPN / IPsec
        Site-to-site connections  IKE version, custom IPsec / IKE policy, DH / PFS groups, ciphers
        VPN gateways              SKU, point-to-site protocols, P2S root certificates
      Keys & certificates
        Key Vault keys            type, size / curve, HSM-backed, expiry (management plane)
        Key Vault certificates    key type / size, signature algorithm, expiry (optional:
                                  -IncludeKeyVaultCertificates; needs data-plane read access)
      Entra ID
        App registration and enterprise app certificates (including SAML signing certificates):
        key algorithm / size, signature algorithm, expiry
        Federated domains: token signing certificates (current and next)
        Certificate-based authentication: trusted certificate authorities

    Output is one CSV with two kinds of row (RecordType):
      Check          one row per setting checked
      Subscription   one row per subscription (and one for Entra ID): checks made, errors

    Load it into PostQuantumReadinessDashboard.html (same folder).

    REQUIREMENTS
      * Az.Accounts module (Install-Module Az.Accounts -Scope CurrentUser), or a managed identity.
      * Reader on the subscriptions or management group.
      * For the Entra checks: Application.Read.All, Domain.Read.All and Organization.Read.All
        (Directory.Read.All covers the last two), as the signed-in user or the managed identity.
        Checks that can't be read show as "Not checked" with the permission needed.
      * -IncludeKeyVaultCertificates: Key Vault Reader (or a "list/get certificates" access
        policy) on each vault, and network access to the vaults' data plane.

.PARAMETER TenantId
    Tenant to report on. Defaults to the current Az context's tenant.

.PARAMETER SubscriptionId
    Only these subscriptions.

.PARAMETER ManagementGroupId
    Only subscriptions under this management group.

.PARAMETER SkipAzure
    Only the Entra ID checks.

.PARAMETER SkipEntra
    Only the Azure checks.

.PARAMETER SkipDetailChecks
    Don't make per-resource calls (App Service config, database server parameters, Front Door
    custom domains, Key Vault keys). Faster; those checks show as "Not checked".

.PARAMETER IncludeKeyVaultCertificates
    Also read each Key Vault's certificates (data plane; one call per certificate).

.PARAMETER ManagedIdentityClientId
    Run unattended as this user-assigned managed identity (e.g. in Azure Functions). -TenantId
    is required.

.PARAMETER OutputPath
    CSV to write.

.EXAMPLE
    Connect-AzAccount -TenantId contoso.onmicrosoft.com
    .\Get-PostQuantumReadinessReport.ps1 -OutputPath .\pqc.csv

.EXAMPLE
    .\Get-PostQuantumReadinessReport.ps1 -ManagementGroupId mg-landingzones -IncludeKeyVaultCertificates -OutputPath .\pqc.csv
#>
[CmdletBinding()]
param(
    [string]$TenantId,
    [string[]]$SubscriptionId,
    [string]$ManagementGroupId,
    [switch]$SkipAzure,
    [switch]$SkipEntra,
    [switch]$SkipDetailChecks,
    [switch]$IncludeKeyVaultCertificates,
    [string]$ManagedIdentityClientId,
    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Arm = 'https://management.azure.com'
$Graph = 'https://graph.microsoft.com'

#region Helpers ---------------------------------------------------------------

function Get-Prop {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function ConvertTo-UtcDate {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    try {
        return [datetime]::Parse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal)
    } catch { return $null }
}

function Format-Date($d) { if ($d) { $d.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' } }

$script:MiTokens = @{}
function Get-ManagedIdentityToken {
    <# Token for a resource from the App Service / Functions identity endpoint, or IMDS on a VM. Cached until near expiry. #>
    param([string]$Resource)
    $cached = $script:MiTokens[$Resource]
    if ($cached -and $cached.Expires -gt [datetime]::UtcNow.AddMinutes(5)) { return $cached.Token }
    if ($env:IDENTITY_ENDPOINT -and $env:IDENTITY_HEADER) {
        $uri = "$($env:IDENTITY_ENDPOINT)?resource=$([uri]::EscapeDataString($Resource))&api-version=2019-08-01&client_id=$ManagedIdentityClientId"
        $r = Invoke-RestMethod -Uri $uri -Headers @{ 'X-IDENTITY-HEADER' = $env:IDENTITY_HEADER }
    } else {
        $uri = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=$([uri]::EscapeDataString($Resource))&client_id=$ManagedIdentityClientId"
        $r = Invoke-RestMethod -Uri $uri -Headers @{ Metadata = 'true' }
    }
    $expires = [DateTimeOffset]::FromUnixTimeSeconds([long]$r.expires_on).UtcDateTime
    $script:MiTokens[$Resource] = @{ Token = $r.access_token; Expires = $expires }
    return $r.access_token
}

function Invoke-ApiRequest {
    <#
        Sends an ARM or Graph request and returns an object shaped like Invoke-AzRestMethod's
        (StatusCode, Content, Headers). Uses the managed identity when -ManagedIdentityClientId
        is set, otherwise Invoke-AzRestMethod with the signed-in Az context.
    #>
    param([string]$Uri, [string]$Method = 'GET', [string]$Payload)
    if (-not $ManagedIdentityClientId) {
        $params = @{ Uri = $Uri; Method = $Method }
        if ($Payload) { $params.Payload = $Payload }
        return Invoke-AzRestMethod @params
    }
    $resource = if ($Uri -like 'https://graph.microsoft.com/*') { 'https://graph.microsoft.com' } else { 'https://management.azure.com/' }
    $headers = @{ Authorization = "Bearer $(Get-ManagedIdentityToken $resource)" }
    $p = @{ Uri = $Uri; Method = $Method; Headers = $headers; SkipHttpErrorCheck = $true; UseBasicParsing = $true }
    if ($Payload) { $p.Body = $Payload; $p.ContentType = 'application/json' }
    $r = Invoke-WebRequest @p
    $ra = $r.Headers['Retry-After']
    return [pscustomobject]@{ StatusCode = [int]$r.StatusCode; Content = [string]$r.Content; Headers = @{ RetryAfterSeconds = $(if ($ra) { [int](@($ra)[0]) } else { $null }) } }
}

function Invoke-Rest {
    <# ARM / Graph request with retries on throttling / transient errors. Returns parsed JSON or throws. #>
    param([string]$Uri, [string]$Method = 'GET', [string]$Payload)
    for ($attempt = 1; $attempt -le 6; $attempt++) {
        $r = Invoke-ApiRequest -Uri $Uri -Method $Method -Payload $Payload
        $code = [int]$r.StatusCode
        if ($code -ge 200 -and $code -lt 300) { return ($r.Content | ConvertFrom-Json) }
        if ($code -eq 429 -or $code -ge 500) {
            $wait = 10
            try {
                $ra = if ($r.Headers -is [System.Collections.IDictionary]) { $r.Headers['RetryAfterSeconds'] } else { $r.Headers.RetryAfter.Delta.TotalSeconds }
                if ($ra) { $wait = [math]::Ceiling($ra) }
            } catch { }
            Start-Sleep -Seconds ([math]::Min(60, $wait * $attempt))
            continue
        }
        $msg = try { ($r.Content | ConvertFrom-Json).error.message } catch { $r.Content }
        throw "HTTP $code from $Uri : $msg"
    }
    throw "Gave up after repeated throttling: $Uri"
}

function Invoke-RestPaged {
    param([string]$Uri)
    $next = $Uri
    while ($next) {
        $page = Invoke-Rest -Uri $next
        foreach ($v in @(Get-Prop $page 'value')) { if ($null -ne $v) { $v } }
        $next = Get-Prop $page 'nextLink'
    }
}

function Split-ResourceId {
    <# Returns subscription, resource group, provider type and name from an ARM resource ID. #>
    param([string]$Id)
    $parts = $Id.Trim('/') -split '/'
    $sub = ''; $rg = ''; $type = ''; $name = ''
    for ($i = 0; $i -lt $parts.Count - 1; $i++) {
        if ($parts[$i] -eq 'subscriptions') { $sub = $parts[$i + 1] }
        if ($parts[$i] -eq 'resourceGroups' -or $parts[$i] -eq 'resourcegroups') { $rg = $parts[$i + 1] }
    }
    $pi = [array]::LastIndexOf([string[]]($parts | ForEach-Object { $_.ToLowerInvariant() }), 'providers')
    if ($pi -ge 0 -and $pi + 1 -lt $parts.Count) {
        $ns = $parts[$pi + 1]
        $typeParts = @(); $nameParts = @()
        for ($j = $pi + 2; $j -lt $parts.Count; $j += 2) { $typeParts += $parts[$j]; if ($j + 1 -lt $parts.Count) { $nameParts += $parts[$j + 1] } }
        $type = (@($ns) + $typeParts) -join '/'
        $name = $nameParts -join '/'
    } elseif ($rg) {
        $type = 'Microsoft.Resources/resourceGroups'; $name = $rg
    } elseif ($sub) {
        $type = 'Microsoft.Resources/subscriptions'; $name = $sub
    }
    return @{ Subscription = $sub; ResourceGroup = $rg; Type = $type; Name = $name }
}

function Get-Path {
    <# Nested property by dotted path (null-safe). #>
    param($Object, [string]$Path)
    $o = $Object
    foreach ($p in $Path -split '\.') { if ($null -eq $o) { return $null }; $o = Get-Prop $o $p }
    return $o
}
function Get-List($Object, [string]$Path) { @(Get-Path $Object $Path | Where-Object { $null -ne $_ }) }
function Get-Lid([string]$Id) { if ($Id) { $Id.ToLowerInvariant() } else { '' } }
function Get-NameFromId([string]$Id) { if ($Id) { ($Id.TrimEnd('/') -split '/')[-1] } else { '' } }
function Get-SubscriptionFromLid([string]$Lid) { if ($Lid -match '^/subscriptions/([^/]+)') { $Matches[1] } else { '' } }


function Get-VaultToken {
    <# Key Vault data-plane token: managed identity, or the signed-in Az context. #>
    if ($ManagedIdentityClientId) { return (Get-ManagedIdentityToken 'https://vault.azure.net') }
    $t = Get-AzAccessToken -ResourceUrl 'https://vault.azure.net'
    if ($t.Token -is [securestring]) { return (ConvertFrom-SecureString -SecureString $t.Token -AsPlainText) }
    return [string]$t.Token
}

function Invoke-VaultRest {
    <# GET against a Key Vault's data plane. Returns parsed JSON or throws "HTTP <code> ...". #>
    param([string]$Uri)
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        $r = Invoke-WebRequest -Uri $Uri -Headers @{ Authorization = "Bearer $(Get-VaultToken)" } -SkipHttpErrorCheck -UseBasicParsing
        $code = [int]$r.StatusCode
        if ($code -ge 200 -and $code -lt 300) { return ($r.Content | ConvertFrom-Json) }
        if ($code -eq 429 -or $code -ge 500) { Start-Sleep -Seconds (5 * $attempt); continue }
        $msg = try { ($r.Content | ConvertFrom-Json).error.message } catch { [string]$r.Content }
        throw "HTTP $code from $Uri : $msg"
    }
    throw "Gave up after repeated throttling: $Uri"
}

function Invoke-GraphPaged {
    param([string]$Uri)
    $next = $Uri
    while ($next) {
        $page = Invoke-Rest -Uri $next
        foreach ($v in @(Get-Prop $page 'value')) { if ($null -ne $v) { $v } }
        $next = Get-Prop $page '@odata.nextLink'
    }
}

function Invoke-GraphBatch {
    <# GET requests through Graph $batch, 20 per call. Requests: @(@{ Id; Url }). Returns id -> @{ Status; Body }. #>
    param([object[]]$Requests)
    $out = @{}
    for ($i = 0; $i -lt $Requests.Count; $i += 20) {
        $chunk = @($Requests[$i..([math]::Min($i + 19, $Requests.Count - 1))])
        $pending = $chunk
        for ($attempt = 1; $attempt -le 5 -and $pending.Count; $attempt++) {
            $body = @{ requests = @($pending | ForEach-Object { @{ id = $_.Id; method = 'GET'; url = $_.Url } }) } | ConvertTo-Json -Depth 5
            $res = Invoke-Rest -Uri "$Graph/v1.0/`$batch" -Method POST -Payload $body
            $retry = @()
            foreach ($r in @(Get-Prop $res 'responses')) {
                $st = [int](Get-Prop $r 'status')
                if ($st -eq 429 -or $st -ge 500) { $retry += @($pending | Where-Object { $_.Id -eq (Get-Prop $r 'id') }) }
                else { $out[[string](Get-Prop $r 'id')] = @{ Status = $st; Body = (Get-Prop $r 'body') } }
            }
            $pending = $retry
            if ($pending.Count) { Start-Sleep -Seconds (3 * $attempt) }
        }
        foreach ($p in $pending) { $out[$p.Id] = @{ Status = 429; Body = $null } }
    }
    return $out
}

function Get-HttpCode([string]$Message) { if ($Message -match 'HTTP (\d{3})') { [int]$Matches[1] } else { 0 } }


#region Assessment ----------------------------------------------------------------------

$StatusRank = @{ Urgent = 4; Action = 3; Plan = 2; 'Not checked' = 1; Ready = 0 }
# NIST IR 8547 transition: 112-bit RSA / ECC deprecated after 2030, all RSA / ECC disallowed after 2035
$Deprecate112 = [datetime]::new(2031, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
$DisallowAll = [datetime]::new(2036, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)

function Get-TlsNumber {
    <# '1.2', 'TLS1_2', 'TLSv1_2', 'TLSv1.2', 'Tls12', 'TLS12', 'Tls' (=1.0), 'None' -> 1.0 / 1.1 / 1.2 / 1.3, or $null. #>
    param($Value)
    if ($null -eq $Value) { return $null }
    $v = ([string]$Value).Trim()
    if (-not $v) { return $null }
    if ($v -match '^(?i)none$') { return 0.0 }   # no minimum enforced
    if ($v -match '^(?i)(tls|tlsv)?\s*_?1[._]?([0-3])$') { return [double]("1.$($Matches[2])") }
    if ($v -match '^(?i)tls\s*1([0-3])$') { return [double]("1.$($Matches[1])") }
    if ($v -match '^(?i)tls$') { return 1.0 }
    if ($v -match '(\d)\.(\d)') { return [double]"$($Matches[1]).$($Matches[2])" }
    return $null
}
function Format-Tls($n) { if ($null -eq $n) { 'not set' } elseif ($n -eq 0) { 'none (any version)' } else { 'TLS {0:0.0}' -f $n } }

function Format-TlsKey($n) { if ($null -eq $n) { '' } elseif ($n -eq 0) { '0' } else { '{0:0.0}' -f $n } }
function Get-TlsAssessment {
    <#
        Rates a minimum TLS version. Min13: 'Yes' when the service lets you require TLS 1.3, 'No'
        when it can't, 'Check' when it may (newer API / preview). DefaultWhenUnset: what the
        service uses when the setting is empty.
    #>
    param($Value, [string]$Min13 = 'Check', $DefaultWhenUnset = $null, [string]$Service = 'the service')
    $n = Get-TlsNumber $Value
    $shown = Format-Tls $n
    if ($null -eq $n -and $null -ne $DefaultWhenUnset) { $n = [double]$DefaultWhenUnset; $shown = "not set (defaults to $(Format-Tls $n))" }
    if ($null -eq $n) {
        return @{ MinTls = (Format-TlsKey $n); Status = 'Action'; Current = $shown; Finding = "Minimum TLS version isn't set"; Recommendation = 'Set the minimum TLS version explicitly to 1.2 (or 1.3 where offered).' }
    }
    if ($n -lt 1.2) {
        return @{ MinTls = (Format-TlsKey $n); Status = 'Urgent'; Current = $shown; Finding = "Allows $(if ($n -eq 0) { 'any TLS version' } else { "TLS $('{0:0.0}' -f $n)" }): old, weak protocol versions"
            Recommendation = 'Raise the minimum TLS version to 1.2 now (check client compatibility first); TLS 1.0 / 1.1 are deprecated and broken by known attacks.' }
    }
    if ($n -ge 1.3) {
        return @{ MinTls = (Format-TlsKey $n); Status = 'Ready'; Current = $shown; Finding = 'Requires TLS 1.3: ready for post-quantum (hybrid ML-KEM) key exchange as it is rolled out'; Recommendation = '' }
    }
    switch ($Min13) {
        'Yes' { return @{ MinTls = (Format-TlsKey $n); Status = 'Plan'; Current = $shown; Finding = "TLS 1.2 minimum; $Service can require TLS 1.3"
                Recommendation = 'Move the minimum to TLS 1.3 once your clients support it: post-quantum key exchange is only being added to TLS 1.3, and a 1.2 minimum lets clients fall back to classical-only key exchange.' } }
        'No' { return @{ MinTls = (Format-TlsKey $n); Status = 'Ready'; Current = $shown; Finding = "TLS 1.2 minimum: the highest minimum $Service currently offers"
                Recommendation = 'Keep TLS 1.2 as the minimum; move to 1.3 when the service offers it.' } }
        default { return @{ MinTls = (Format-TlsKey $n); Status = 'Plan'; Current = $shown; Finding = 'TLS 1.2 minimum'
                Recommendation = 'Check whether the service now offers a TLS 1.3 minimum (newer API versions add it) and plan to require 1.3 once clients support it.' } }
    }
}

function Get-CertificateInfo {
    <# Parses a base64 DER certificate: algorithm, key size, curve, signature algorithm, validity. $null if unreadable. #>
    param([string]$Base64)
    if (-not $Base64) { return $null }
    try {
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($Base64))
    } catch { return $null }
    $alg = ''; $size = 0; $curve = ''
    $oid = $cert.PublicKey.Oid.Value
    if ($oid -eq '1.2.840.113549.1.1.1') {
        $alg = 'RSA'; $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert); if ($rsa) { $size = $rsa.ExportParameters($false).Modulus.Length * 8 }
    } elseif ($oid -eq '1.2.840.10045.2.1') {
        $alg = 'EC'; $ec = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($cert); if ($ec) { $size = switch ($ec.ExportParameters($false).Q.X.Length) { 32 { 256 } 48 { 384 } 66 { 521 } default { $_ * 8 } }; $curve = "P-$size" }
    } else { $alg = [string]$cert.PublicKey.Oid.FriendlyName; if (-not $alg) { $alg = $oid } }
    return @{
        Algorithm = $alg; KeySize = $size; Curve = $curve; Signature = [string]$cert.SignatureAlgorithm.FriendlyName
        NotAfter = $cert.NotAfter.ToUniversalTime(); NotBefore = $cert.NotBefore.ToUniversalTime()
        Subject = $cert.Subject; Issuer = $cert.Issuer; Thumbprint = $cert.Thumbprint; SelfSigned = ($cert.Subject -eq $cert.Issuer)
    }
}

function Get-SecurityBits([string]$Algorithm, [int]$KeySize) {
    switch -Regex ($Algorithm) {
        '^RSA' { if ($KeySize -ge 15360) { 256 } elseif ($KeySize -ge 7680) { 192 } elseif ($KeySize -ge 3072) { 128 } elseif ($KeySize -ge 2048) { 112 } else { 80 } }
        '^EC' { if ($KeySize -ge 512) { 256 } elseif ($KeySize -ge 384) { 192 } elseif ($KeySize -ge 256) { 128 } elseif ($KeySize -ge 224) { 112 } else { 96 } }
        '^oct' { if ($KeySize) { $KeySize } else { 256 } }
        default { 0 }
    }
}

function Get-KeyAssessment {
    <#
        Rates an asymmetric key or certificate against today's minimums and the NIST IR 8547
        transition dates. Algorithm: RSA / EC / oct (symmetric). Expires: $null = no expiry.
    #>
    param([string]$Algorithm, [int]$KeySize, [string]$Signature, $Expires, [string]$What = 'key', [switch]$Rotates)
    $bits = Get-SecurityBits $Algorithm $KeySize
    $desc = if ($Algorithm -match '^EC' -and $KeySize) { "EC P-$KeySize" } elseif ($KeySize) { "$Algorithm $KeySize" } else { $Algorithm }
    $exp = if ($Expires) { ConvertTo-UtcDate $Expires } else { $null }
    $expText = if ($exp) { "expires $($exp.ToString('yyyy-MM-dd'))" } else { 'no expiry date' }
    if ($Algorithm -match '^oct') {
        if ($bits -ge 256) { return @{ Status = 'Ready'; Desc = $desc; Finding = 'Symmetric (AES) key: 256-bit symmetric keys stay secure against quantum attacks'; Recommendation = '' } }
        return @{ Status = 'Plan'; Desc = $desc; Finding = "Symmetric key of $bits bits"; Recommendation = 'Use 256-bit symmetric keys: quantum attacks halve the effective strength of symmetric keys.' }
    }
    if (-not $bits) { return @{ Status = 'Not checked'; Desc = $desc; Finding = "Unrecognised $What algorithm '$Algorithm'"; Recommendation = 'Check the algorithm manually.' } }
    if ($Signature -match '(?i)md5|sha1') {
        return @{ Status = 'Urgent'; Desc = $desc; Finding = "Signed with $Signature (broken hash), $expText"; Recommendation = "Replace the $What with one signed with SHA-256 or stronger." }
    }
    if ($bits -lt 112) {
        return @{ Status = 'Urgent'; Desc = $desc; Finding = "$desc is below today's minimum (112-bit security), $expText"; Recommendation = "Replace the $What with RSA 3072+ or EC P-384 now." }
    }
    if ($bits -eq 112) {
        if (-not $exp -or $exp -ge $Deprecate112) {
            return @{ Status = 'Action'; Desc = $desc; Finding = "$desc ($expText): RSA-2048-class keys are deprecated after 2030 (NIST IR 8547)"
                Recommendation = "Replace or re-issue the $What with RSA 3072+ or EC P-384 before 2031$(if (-not $exp) { ', and give it an expiry date' })." }
        }
        return @{ Status = 'Plan'; Desc = $desc; Finding = "$desc, $expText (before the 2030 deprecation)"; Recommendation = "When renewing, use RSA 3072+ or EC P-384 (or ML-DSA once supported)." }
    }
    if (-not $exp -or $exp -ge $DisallowAll) {
        return @{ Status = 'Plan'; Desc = $desc; Finding = "$desc ($expText): strong today, but all RSA / ECC is disallowed after 2035 (NIST IR 8547)"
            Recommendation = "$(if (-not $exp -and -not $Rotates) { "Set an expiry / rotation policy and " } else { '' })plan to move to post-quantum algorithms (ML-DSA / ML-KEM) when the platform supports them." }
    }
    return @{ Status = 'Ready'; Desc = $desc; Finding = "$desc, ${expText}: strongest classical option, retired before the 2035 cut-off"; Recommendation = 'Move to post-quantum algorithms (ML-DSA / ML-KEM) at renewal once supported.' }
}

$checks = [System.Collections.Generic.List[object]]::new()
$reportTime = Format-Date ([datetime]::UtcNow)
$subNames = @{}
$subStats = @{}
function Add-Check {
    param([string]$Area = 'Azure', [string]$Category, [string]$Service, [string]$Name, [string]$ResourceId = '', [string]$ResourceGroup = '',
        [string]$SubscriptionId = '', [string]$Location = '', [string]$Setting, [string]$Current = '', [string]$Target = '', [string]$Status,
        [string]$Tls13 = '', [string]$MinTls = '', [string]$QuantumRisk = '', [string]$Algorithm = '', [string]$Expires = '', [string]$Finding = '', [string]$Recommendation = '', [string]$Detail = '')
    $statKey = if ($Area -eq 'Entra ID') { 'entra' } else { $SubscriptionId.ToLowerInvariant() }
    if ($subStats.ContainsKey($statKey)) { $subStats[$statKey].Checks++; if ($Status -ne 'Ready') { $subStats[$statKey].Open++ } }
    $checks.Add([pscustomobject][ordered]@{
        RecordType = 'Check'; Area = $Area; Category = $Category; Service = $Service; ResourceName = $Name; Setting = $Setting
        CurrentValue = $Current; Target = $Target; Status = $Status; Tls13Minimum = $Tls13; MinTls = $MinTls; QuantumRisk = $QuantumRisk; Algorithm = $Algorithm; Expires = $Expires
        Finding = $Finding; Recommendation = $Recommendation; Detail = $Detail
        ResourceGroup = $ResourceGroup; SubscriptionId = $SubscriptionId; SubscriptionName = $(if ($SubscriptionId) { $subNames[$SubscriptionId.ToLowerInvariant()] } else { '' })
        Location = $Location; ResourceId = $ResourceId
        ChecksMade = ''; OpenItems = ''; Errors = ''; Scope = ''; ReportGeneratedUtc = $reportTime
    })
}
function Add-ResourceCheck {
    <# Add-Check for an Azure resource from Resource Graph. #>
    param($Res, [string]$Category, [string]$Service, [string]$Setting, [hashtable]$A, [string]$Target = '', [string]$Tls13 = '', [string]$QuantumRisk = '', [string]$Name = '', [string]$Detail = '', [string]$Algorithm = '', [string]$Expires = '')
    Add-Check -Category $Category -Service $Service -Name $(if ($Name) { $Name } else { [string]$Res.name }) -ResourceId ([string]$Res.id) -ResourceGroup ([string](Get-Prop $Res 'resourceGroup')) `
        -SubscriptionId ([string](Get-Prop $Res 'subscriptionId')) -Location ([string](Get-Prop $Res 'location')) -Setting $Setting -Current $(if ($A.ContainsKey('Current')) { $A.Current } else { [string]$A['Desc'] }) `
        -Target $Target -Status $A.Status -Tls13 $Tls13 -MinTls $(if ($A.ContainsKey('MinTls')) { [string]$A.MinTls } else { '' }) -QuantumRisk $QuantumRisk -Finding $A.Finding -Recommendation $A.Recommendation -Detail $Detail -Algorithm $Algorithm -Expires $Expires
}
function Add-NotChecked {
    param($Res, [string]$Category, [string]$Service, [string]$Setting, [string]$Reason, [string]$Area = 'Azure', [string]$Name = '')
    $Reason = $Reason -replace ' from https://\S+ :', ':'   # drop the request URI from "HTTP 403 from <uri> : message"
    if ($Res) {
        Add-ResourceCheck -Res $Res -Category $Category -Service $Service -Setting $Setting -Name $Name -A @{ Status = 'Not checked'; Current = ''; Finding = $Reason; Recommendation = '' }
        $k = ([string](Get-Prop $Res 'subscriptionId')).ToLowerInvariant()
        if ($subStats.ContainsKey($k) -and $subStats[$k].Errors.Count -lt 20) { $subStats[$k].Errors.Add("$($Res.name): $Reason") }
    } else {
        Add-Check -Area $Area -Category $Category -Service $Service -Name $Name -Setting $Setting -Status 'Not checked' -Finding $Reason
        if ($subStats.ContainsKey('entra') -and $Area -eq 'Entra ID') { $subStats['entra'].Errors.Add("${Name}: $Reason") }
    }
}

$QR_KEX = 'Key exchange: harvest now, decrypt later'
$QR_SIG = 'Signatures: forgery once RSA / ECC breaks'
$QR_SYM = 'Symmetric: quantum-resistant at 256 bits'

#endregion

#region Connect & scope ---------------------------------------------------------------

if ($SkipAzure -and $SkipEntra) { throw 'Nothing to do: -SkipAzure and -SkipEntra were both given.' }
if ($ManagedIdentityClientId) {
    if (-not $TenantId) { throw '-TenantId is required with -ManagedIdentityClientId.' }
    Write-Host "Using managed identity $ManagedIdentityClientId"
} else {
    if (-not (Get-Module -ListAvailable -Name Az.Accounts)) {
        throw 'Az.Accounts module not found. Install it with: Install-Module Az.Accounts -Scope CurrentUser'
    }
    Import-Module Az.Accounts
    $ctx = Get-AzContext
    if (-not $ctx -or ($TenantId -and $ctx.Tenant.Id -ne $TenantId)) {
        $p = @{}; if ($TenantId) { $p.TenantId = $TenantId }
        Connect-AzAccount @p | Out-Null
        $ctx = Get-AzContext
    }
    if (-not $TenantId) { $TenantId = $ctx.Tenant.Id }
}

function Invoke-Arg {
    <# Resource Graph query across the subscriptions in scope, all pages. #>
    param([string]$Query, [string[]]$Subscriptions, [string]$ManagementGroup)
    $out = [System.Collections.Generic.List[object]]::new()
    $batches = [System.Collections.Generic.List[object]]::new()
    if ($ManagementGroup) { $batches.Add(@()) }
    else { for ($i = 0; $i -lt $Subscriptions.Count; $i += 1000) { $batches.Add(@($Subscriptions[$i..([math]::Min($i + 999, $Subscriptions.Count - 1))])) } }
    foreach ($batch in $batches) {
        $skip = $null
        do {
            $body = @{ query = $Query; options = @{ '$top' = 1000; resultFormat = 'objectArray' } }
            if ($ManagementGroup) { $body.managementGroups = @($ManagementGroup) } else { $body.subscriptions = @($batch) }
            if ($skip) { $body.options['$skipToken'] = $skip }
            $res = Invoke-Rest -Uri "$Arm/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01" -Method POST -Payload ($body | ConvertTo-Json -Depth 6)
            foreach ($r in @(Get-Prop $res 'data')) { if ($null -ne $r) { $out.Add($r) } }
            $skip = Get-Prop $res '$skipToken'
        } while ($skip)
    }
    return $out.ToArray()
}

$subs = @()
if (-not $SkipAzure) {
    Write-Host 'Retrieving subscriptions...' -ForegroundColor Cyan
    $subs = @(Invoke-RestPaged -Uri "$Arm/subscriptions?api-version=2022-12-01" |
        Where-Object { (Get-Prop $_ 'tenantId') -eq $TenantId -and (Get-Prop $_ 'state') -in 'Enabled', 'PastDue', 'Warned' })
    if ($ManagementGroupId) {
        $inMg = @(Invoke-Arg -Query "resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | project subscriptionId" -ManagementGroup $ManagementGroupId |
            ForEach-Object { [string]$_.subscriptionId })
        $subs = @($subs | Where-Object { $_.subscriptionId -in $inMg })
    }
    if ($SubscriptionId) { $subs = @($subs | Where-Object { $_.subscriptionId -in $SubscriptionId }) }
    if (-not $subs.Count) { throw 'No subscriptions in scope (check -SubscriptionId / -ManagementGroupId and Reader access), or use -SkipAzure.' }
    foreach ($s in $subs) {
        $subNames[$s.subscriptionId.ToLowerInvariant()] = $s.displayName
        $subStats[$s.subscriptionId.ToLowerInvariant()] = @{ Checks = 0; Open = 0; Errors = [System.Collections.Generic.List[string]]::new() }
    }
    Write-Host "  $($subs.Count) subscription(s)$(if ($ManagementGroupId) { " under $ManagementGroupId" })."
}
if (-not $SkipEntra) { $subStats['entra'] = @{ Checks = 0; Open = 0; Errors = [System.Collections.Generic.List[string]]::new() } }
$subIds = @($subs | ForEach-Object { $_.subscriptionId })

#endregion

#region Azure ----------------------------------------------------------------------------

if (-not $SkipAzure) {
    $types = @('microsoft.web/sites', 'microsoft.sql/servers', 'microsoft.sql/managedinstances', 'microsoft.dbforpostgresql/flexibleservers',
        'microsoft.dbformysql/flexibleservers', 'microsoft.network/applicationgateways', 'microsoft.cdn/profiles', 'microsoft.network/frontdoors',
        'microsoft.storage/storageaccounts', 'microsoft.cache/redis', 'microsoft.eventhub/namespaces', 'microsoft.servicebus/namespaces',
        'microsoft.documentdb/databaseaccounts', 'microsoft.apimanagement/service', 'microsoft.devices/iothubs', 'microsoft.network/connections',
        'microsoft.network/virtualnetworkgateways', 'microsoft.keyvault/vaults')
    Write-Host 'Reading resources (Resource Graph)...' -ForegroundColor Cyan
    $q = "resources | where type in~ ('$($types -join "','")') | project id, name, type, kind, location, resourceGroup, subscriptionId, sku, properties"
    $resources = @(Invoke-Arg -Query $q -Subscriptions $subIds -ManagementGroup $(if ($ManagementGroupId) { $ManagementGroupId } else { '' }))
    $resources = @($resources | Where-Object { ([string]$_.subscriptionId).ToLowerInvariant() -in $subStats.Keys })
    Write-Host "  $($resources.Count) resource(s) to check."
    $byType = @{}
    foreach ($r in $resources) { $t = ([string]$r.type).ToLowerInvariant(); if (-not $byType.ContainsKey($t)) { $byType[$t] = [System.Collections.Generic.List[object]]::new() }; $byType[$t].Add($r) }
    function Get-OfType([string]$Type) { if ($byType.ContainsKey($Type)) { , $byType[$Type].ToArray() } else { , @() } }
    $CatTls = 'TLS (data in transit)'

    # --- App Service / Functions ---------------------------------------------------------
    foreach ($site in (Get-OfType 'microsoft.web/sites')) {
        $kind = [string](Get-Prop $site 'kind')
        $svc = if ($kind -match 'functionapp') { 'Function App' } elseif ($kind -match 'workflowapp') { 'Logic App (Standard)' } else { 'App Service' }
        $p = Get-Prop $site 'properties'
        if ((Get-Prop $p 'httpsOnly') -ne $true) {
            Add-ResourceCheck -Res $site -Category $CatTls -Service $svc -Setting 'HTTPS only' -Target 'On' -QuantumRisk $QR_KEX -A @{
                Status = 'Urgent'; Current = 'Off'; Finding = 'Accepts plain HTTP (unencrypted)'; Recommendation = 'Turn on HTTPS Only.' }
        } else {
            Add-ResourceCheck -Res $site -Category $CatTls -Service $svc -Setting 'HTTPS only' -Target 'On' -A @{ Status = 'Ready'; Current = 'On'; Finding = 'HTTP is redirected to HTTPS'; Recommendation = '' }
        }
        if ($SkipDetailChecks) { Add-NotChecked -Res $site -Category $CatTls -Service $svc -Setting 'Minimum TLS' -Reason 'Skipped (-SkipDetailChecks)'; continue }
        try {
            $cfg = Get-Prop (Invoke-Rest -Uri "$Arm$($site.id)/config/web?api-version=2023-12-01") 'properties'
        } catch { Add-NotChecked -Res $site -Category $CatTls -Service $svc -Setting 'Minimum TLS' -Reason "Couldn't read the site configuration: $($_.Exception.Message)"; continue }
        $a = Get-TlsAssessment -Value (Get-Prop $cfg 'minTlsVersion') -Min13 'Yes' -DefaultWhenUnset 1.2 -Service 'App Service'
        Add-ResourceCheck -Res $site -Category $CatTls -Service $svc -Setting 'Minimum TLS (site)' -A $a -Target 'TLS 1.3' -Tls13 'Yes' -QuantumRisk $QR_KEX
        $a = Get-TlsAssessment -Value (Get-Prop $cfg 'scmMinTlsVersion') -Min13 'Yes' -DefaultWhenUnset 1.2 -Service 'App Service'
        Add-ResourceCheck -Res $site -Category $CatTls -Service $svc -Setting 'Minimum TLS (SCM / Kudu)' -A $a -Target 'TLS 1.3' -Tls13 'Yes' -QuantumRisk $QR_KEX
        $ftps = [string](Get-Prop $cfg 'ftpsState')
        $fa = switch ($ftps) {
            'AllAllowed' { @{ Status = 'Urgent'; Current = 'FTP and FTPS'; Finding = 'Plain FTP allowed: credentials and files sent unencrypted'; Recommendation = 'Set FTP state to FTPS only, or Disabled if FTP deployment isn''t used.' } }
            'FtpsOnly' { @{ Status = 'Ready'; Current = 'FTPS only'; Finding = 'Only encrypted FTPS allowed'; Recommendation = 'Disable FTP/FTPS entirely if deployments don''t use it.' } }
            default { @{ Status = 'Ready'; Current = $(if ($ftps) { $ftps } else { 'not set' }); Finding = 'FTP disabled'; Recommendation = '' } }
        }
        Add-ResourceCheck -Res $site -Category $CatTls -Service $svc -Setting 'FTP state' -A $fa -Target 'Disabled'
        $cs = [string](Get-Prop $cfg 'minTlsCipherSuite')
        if ($cs) {
            Add-ResourceCheck -Res $site -Category $CatTls -Service $svc -Setting 'Minimum TLS cipher suite' -A @{ Status = 'Ready'; Current = $cs; Finding = 'Minimum cipher suite set'; Recommendation = '' }
        }
    }

    # --- Azure SQL / SQL Managed Instance ----------------------------------------------
    foreach ($s in (Get-OfType 'microsoft.sql/servers')) {
        if ((Get-Prop $s 'kind') -match 'analytics') { continue }   # Synapse workspace SQL pools: not configurable here
        $v = Get-Path $s 'properties.minimalTlsVersion'
        if ($v -eq 'None') { $v = 'None' }
        $a = Get-TlsAssessment -Value $v -Min13 'Yes' -DefaultWhenUnset 0 -Service 'Azure SQL'
        Add-ResourceCheck -Res $s -Category $CatTls -Service 'Azure SQL server' -Setting 'Minimal TLS version' -A $a -Target 'TLS 1.3' -Tls13 'Yes' -QuantumRisk $QR_KEX
    }
    foreach ($s in (Get-OfType 'microsoft.sql/managedinstances')) {
        $a = Get-TlsAssessment -Value (Get-Path $s 'properties.minimalTlsVersion') -Min13 'Check' -DefaultWhenUnset 1.2 -Service 'SQL Managed Instance'
        Add-ResourceCheck -Res $s -Category $CatTls -Service 'SQL Managed Instance' -Setting 'Minimal TLS version' -A $a -Target 'TLS 1.2+' -Tls13 'Check' -QuantumRisk $QR_KEX
    }

    # --- PostgreSQL / MySQL flexible servers (server parameters) -------------------------
    foreach ($s in (Get-OfType 'microsoft.dbforpostgresql/flexibleservers')) {
        if ($SkipDetailChecks) { Add-NotChecked -Res $s -Category $CatTls -Service 'PostgreSQL flexible server' -Setting 'ssl_min_protocol_version' -Reason 'Skipped (-SkipDetailChecks)'; continue }
        try {
            $min = Get-Path (Invoke-Rest -Uri "$Arm$($s.id)/configurations/ssl_min_protocol_version?api-version=2022-12-01") 'properties.value'
            $sec = Get-Path (Invoke-Rest -Uri "$Arm$($s.id)/configurations/require_secure_transport?api-version=2022-12-01") 'properties.value'
        } catch { Add-NotChecked -Res $s -Category $CatTls -Service 'PostgreSQL flexible server' -Setting 'ssl_min_protocol_version' -Reason "Couldn't read server parameters: $($_.Exception.Message)"; continue }
        Add-ResourceCheck -Res $s -Category $CatTls -Service 'PostgreSQL flexible server' -Setting 'ssl_min_protocol_version' -A (Get-TlsAssessment -Value $min -Min13 'Yes' -DefaultWhenUnset 1.2 -Service 'PostgreSQL') -Target 'TLSv1.3' -Tls13 'Yes' -QuantumRisk $QR_KEX
        if ("$sec" -match '^(?i)off$') {
            Add-ResourceCheck -Res $s -Category $CatTls -Service 'PostgreSQL flexible server' -Setting 'require_secure_transport' -Target 'on' -QuantumRisk $QR_KEX -A @{ Status = 'Urgent'; Current = 'off'; Finding = 'Unencrypted connections allowed'; Recommendation = 'Set require_secure_transport to ON.' }
        }
    }
    foreach ($s in (Get-OfType 'microsoft.dbformysql/flexibleservers')) {
        if ($SkipDetailChecks) { Add-NotChecked -Res $s -Category $CatTls -Service 'MySQL flexible server' -Setting 'tls_version' -Reason 'Skipped (-SkipDetailChecks)'; continue }
        try {
            $tv = [string](Get-Path (Invoke-Rest -Uri "$Arm$($s.id)/configurations/tls_version?api-version=2023-12-30") 'properties.value')
            $sec = Get-Path (Invoke-Rest -Uri "$Arm$($s.id)/configurations/require_secure_transport?api-version=2023-12-30") 'properties.value'
        } catch { Add-NotChecked -Res $s -Category $CatTls -Service 'MySQL flexible server' -Setting 'tls_version' -Reason "Couldn't read server parameters: $($_.Exception.Message)"; continue }
        # tls_version is the list of allowed versions, e.g. "TLSv1.2,TLSv1.3": the lowest is the minimum
        $lowest = @($tv -split ',' | ForEach-Object { Get-TlsNumber $_ } | Where-Object { $null -ne $_ } | Sort-Object | Select-Object -First 1)
        $a = Get-TlsAssessment -Value $(if ($lowest.Count) { "$($lowest[0])" } else { $null }) -Min13 'Yes' -DefaultWhenUnset 1.2 -Service 'MySQL'
        if ($tv) { $a.Current = "$tv" }
        Add-ResourceCheck -Res $s -Category $CatTls -Service 'MySQL flexible server' -Setting 'tls_version' -A $a -Target 'TLSv1.3' -Tls13 'Yes' -QuantumRisk $QR_KEX
        if ("$sec" -match '^(?i)off$') {
            Add-ResourceCheck -Res $s -Category $CatTls -Service 'MySQL flexible server' -Setting 'require_secure_transport' -Target 'ON' -QuantumRisk $QR_KEX -A @{ Status = 'Urgent'; Current = 'OFF'; Finding = 'Unencrypted connections allowed'; Recommendation = 'Set require_secure_transport to ON.' }
        }
    }

    # --- Application Gateway ------------------------------------------------------------
    $AgwPolicies = @{
        'AppGwSslPolicy20150501' = @{ Min = 1.0; Tls13 = $false }
        'AppGwSslPolicy20170401' = @{ Min = 1.1; Tls13 = $false }
        'AppGwSslPolicy20170401S' = @{ Min = 1.2; Tls13 = $false }
        'AppGwSslPolicy20220101' = @{ Min = 1.2; Tls13 = $true }
        'AppGwSslPolicy20220101S' = @{ Min = 1.2; Tls13 = $true }
    }
    function Get-AgwPolicyAssessment($Policy, [bool]$V1) {
        $type = [string](Get-Prop $Policy 'policyType'); $name = [string](Get-Prop $Policy 'policyName')
        $minP = [string](Get-Prop $Policy 'minProtocolVersion')
        $min = $null; $tls13 = $false; $label = ''
        if (-not $Policy -or (-not $type -and -not $name -and -not $minP)) {
            return @{ MinTls = '1.0'; Status = 'Action'; Current = 'not set (service default)'; Finding = 'No TLS policy set: older gateways default to AppGwSslPolicy20150501 (TLS 1.0, no TLS 1.3)'
                Recommendation = 'Set the TLS policy explicitly: AppGwSslPolicy20220101S, or a CustomV2 policy with minimum TLSv1_3 once clients support it.' }
        }
        if ($type -eq 'Predefined' -or ($name -and -not $minP)) {
            $label = $name; $d = $AgwPolicies[$name]
            if ($d) { $min = $d.Min; $tls13 = $d.Tls13 }
        } else {
            $label = "$type, minimum $minP"; $min = Get-TlsNumber $minP; $tls13 = ($type -eq 'CustomV2')
        }
        if ($null -eq $min) { return @{ Status = 'Not checked'; Current = $label; Finding = "Unrecognised TLS policy '$label'"; Recommendation = 'Check the policy manually.' } }
        if ($min -lt 1.2) { return @{ MinTls = (Format-TlsKey $min); Status = 'Urgent'; Current = $label; Finding = "Policy allows TLS $('{0:0.0}' -f $min)"; Recommendation = 'Switch to AppGwSslPolicy20220101S (TLS 1.2+, TLS 1.3 enabled) or a CustomV2 policy.' } }
        if (-not $tls13) {
            $why = if ($V1) { 'v1 SKUs can''t use TLS 1.3 policies (and are retired): migrate to Application Gateway v2' } else { 'this policy can''t negotiate TLS 1.3, so post-quantum key exchange can''t be used' }
            return @{ MinTls = (Format-TlsKey $min); Status = 'Action'; Current = $label; Finding = "TLS 1.2 only: $why"; Recommendation = 'Switch to AppGwSslPolicy20220101S or a CustomV2 policy (TLS 1.3 enabled).' }
        }
        if ($min -ge 1.3) { return @{ MinTls = (Format-TlsKey $min); Status = 'Ready'; Current = $label; Finding = 'Requires TLS 1.3'; Recommendation = '' } }
        return @{ MinTls = (Format-TlsKey $min); Status = 'Plan'; Current = $label; Finding = 'TLS 1.3 negotiated, TLS 1.2 still allowed'; Recommendation = 'Use a CustomV2 policy with minimum TLSv1_3 once clients support it.' }
    }
    foreach ($g in (Get-OfType 'microsoft.network/applicationgateways')) {
        $tier = [string](Get-Path $g 'properties.sku.tier'); $v1 = $tier -in 'Standard', 'WAF'
        $a = Get-AgwPolicyAssessment (Get-Path $g 'properties.sslPolicy') $v1
        Add-ResourceCheck -Res $g -Category $CatTls -Service 'Application Gateway' -Setting 'TLS policy (default)' -A $a -Target 'CustomV2, TLSv1_3' -Tls13 $(if ($v1) { 'No' } else { 'Yes' }) -QuantumRisk $QR_KEX -Detail "SKU tier: $tier"
        foreach ($prof in (Get-List $g 'properties.sslProfiles')) {
            $pa = Get-AgwPolicyAssessment (Get-Path $prof 'properties.sslPolicy') $v1
            if ($pa.Current -like 'not set*') { continue }   # profile inherits the gateway policy
            Add-ResourceCheck -Res $g -Category $CatTls -Service 'Application Gateway' -Setting "TLS policy (SSL profile $($prof.name))" -A $pa -Target 'CustomV2, TLSv1_3' -Tls13 $(if ($v1) { 'No' } else { 'Yes' }) -QuantumRisk $QR_KEX
        }
    }

    # --- Front Door / CDN ------------------------------------------------------------------
    foreach ($fd in (Get-OfType 'microsoft.network/frontdoors')) {
        foreach ($fe in (Get-List $fd 'properties.frontendEndpoints')) {
            $hc = Get-Path $fe 'properties.customHttpsConfiguration'
            if (-not $hc) { continue }
            $a = Get-TlsAssessment -Value (Get-Prop $hc 'minimumTlsVersion') -Min13 'No' -DefaultWhenUnset 1.2 -Service 'Front Door (classic)'
            if ($a.Status -eq 'Ready') { $a.Status = 'Action'; $a.Recommendation = 'Front Door (classic) is being retired: migrate to Front Door Standard / Premium (TLS 1.3 supported).' }
            Add-ResourceCheck -Res $fd -Category $CatTls -Service 'Front Door (classic)' -Setting "Minimum TLS ($(Get-Path $fe 'properties.hostName'))" -A $a -Target 'Migrate to Standard / Premium' -Tls13 'No' -QuantumRisk $QR_KEX
        }
    }
    foreach ($cdn in (Get-OfType 'microsoft.cdn/profiles')) {
        $skuName = [string](Get-Path $cdn 'sku.name')
        if ($skuName -notmatch 'AzureFrontDoor') { continue }   # classic CDN profiles: custom domain TLS is managed per endpoint
        if ($SkipDetailChecks) { Add-NotChecked -Res $cdn -Category $CatTls -Service 'Front Door' -Setting 'Custom domain minimum TLS' -Reason 'Skipped (-SkipDetailChecks)'; continue }
        try { $doms = @(Invoke-RestPaged -Uri "$Arm$($cdn.id)/customDomains?api-version=2024-02-01") }
        catch { Add-NotChecked -Res $cdn -Category $CatTls -Service 'Front Door' -Setting 'Custom domain minimum TLS' -Reason "Couldn't read custom domains: $($_.Exception.Message)"; continue }
        foreach ($d in $doms) {
            $a = Get-TlsAssessment -Value (Get-Path $d 'properties.tlsSettings.minimumTlsVersion') -Min13 'Check' -DefaultWhenUnset 1.2 -Service 'Front Door'
            Add-ResourceCheck -Res $cdn -Category $CatTls -Service 'Front Door' -Setting "Minimum TLS ($(Get-Path $d 'properties.hostName'))" -A $a -Target 'TLS 1.2+ (1.3 when offered)' -Tls13 'Check' -QuantumRisk $QR_KEX `
                -Detail "Certificate: $(Get-Path $d 'properties.tlsSettings.certificateType')"
        }
    }

    # --- Storage, Redis, messaging, Cosmos DB, IoT Hub (Resource Graph properties) ------------
    foreach ($s in (Get-OfType 'microsoft.storage/storageaccounts')) {
        $p = Get-Prop $s 'properties'
        $a = Get-TlsAssessment -Value (Get-Prop $p 'minimumTlsVersion') -Min13 'Check' -DefaultWhenUnset 1.0 -Service 'Storage'
        Add-ResourceCheck -Res $s -Category $CatTls -Service 'Storage account' -Setting 'Minimum TLS version' -A $a -Target 'TLS1_2 (TLS1_3 when offered)' -Tls13 'Check' -QuantumRisk $QR_KEX
        if ((Get-Prop $p 'supportsHttpsTrafficOnly') -eq $false) {
            Add-ResourceCheck -Res $s -Category $CatTls -Service 'Storage account' -Setting 'Secure transfer required' -Target 'Enabled' -QuantumRisk $QR_KEX -A @{ Status = 'Urgent'; Current = 'Disabled'; Finding = 'Accepts unencrypted HTTP / SMB'; Recommendation = 'Enable secure transfer required.' }
        }
    }
    foreach ($s in (Get-OfType 'microsoft.cache/redis')) {
        $p = Get-Prop $s 'properties'
        $a = Get-TlsAssessment -Value (Get-Prop $p 'minimumTlsVersion') -Min13 'No' -DefaultWhenUnset 1.2 -Service 'Azure Cache for Redis'
        Add-ResourceCheck -Res $s -Category $CatTls -Service 'Azure Cache for Redis' -Setting 'Minimum TLS version' -A $a -Target 'TLS 1.2' -Tls13 'No' -QuantumRisk $QR_KEX
        if ((Get-Prop $p 'enableNonSslPort') -eq $true) {
            Add-ResourceCheck -Res $s -Category $CatTls -Service 'Azure Cache for Redis' -Setting 'Non-TLS port (6379)' -Target 'Disabled' -QuantumRisk $QR_KEX -A @{ Status = 'Urgent'; Current = 'Enabled'; Finding = 'Unencrypted port 6379 enabled'; Recommendation = 'Disable the non-TLS port.' }
        }
    }
    foreach ($pair in @(@('microsoft.eventhub/namespaces', 'Event Hubs namespace'), @('microsoft.servicebus/namespaces', 'Service Bus namespace'))) {
        foreach ($s in (Get-OfType $pair[0])) {
            $a = Get-TlsAssessment -Value (Get-Path $s 'properties.minimumTlsVersion') -Min13 'Check' -DefaultWhenUnset 1.2 -Service $pair[1]
            Add-ResourceCheck -Res $s -Category $CatTls -Service $pair[1] -Setting 'Minimum TLS version' -A $a -Target '1.2 (1.3 when offered)' -Tls13 'Check' -QuantumRisk $QR_KEX
        }
    }
    foreach ($s in (Get-OfType 'microsoft.documentdb/databaseaccounts')) {
        $a = Get-TlsAssessment -Value (Get-Path $s 'properties.minimalTlsVersion') -Min13 'Check' -Service 'Cosmos DB'
        Add-ResourceCheck -Res $s -Category $CatTls -Service 'Cosmos DB account' -Setting 'Minimal TLS version' -A $a -Target 'Tls12 (Tls13 when offered)' -Tls13 'Check' -QuantumRisk $QR_KEX
    }
    foreach ($s in (Get-OfType 'microsoft.devices/iothubs')) {
        $a = Get-TlsAssessment -Value (Get-Path $s 'properties.minTlsVersion') -Min13 'Check' -DefaultWhenUnset 1.0 -Service 'IoT Hub'
        Add-ResourceCheck -Res $s -Category $CatTls -Service 'IoT Hub' -Setting 'Minimum TLS version' -A $a -Target '1.2' -Tls13 'Check' -QuantumRisk $QR_KEX
    }

    # --- API Management ------------------------------------------------------------------
    foreach ($s in (Get-OfType 'microsoft.apimanagement/service')) {
        $cp = Get-Path $s 'properties.customProperties'
        $pre = 'Microsoft.WindowsAzure.ApiManagement.Gateway.Security.'
        $isV2 = ([string](Get-Path $s 'sku.name')) -match 'V2$|Consumption'
        foreach ($side in @(@('Protocols', 'client side'), @('Backend.Protocols', 'backend'))) {
            $on = @(); $unset = @()
            foreach ($proto in 'Ssl30', 'Tls10', 'Tls11') {
                $v = [string](Get-Prop $cp "$pre$($side[0]).$proto")
                if ($v -match '^(?i)true$') { $on += $proto } elseif (-not $v) { $unset += $proto }
            }
            $a = if ($on.Count) { @{ MinTls = $(if ($on -contains 'Tls11' -and $on.Count -eq 1) { '1.1' } else { '1.0' }); Status = 'Urgent'; Current = "Enabled: $($on -join ', ')"; Finding = "Old protocols enabled ($($side[1]))"; Recommendation = "Disable $($on -join ', ') on the $($side[1]) (Protocols + ciphers blade)." } }
                elseif ($unset.Count -and -not $isV2) { @{ Status = 'Action'; Current = "Not set: $($unset -join ', ')"; Finding = "TLS 1.0 / 1.1 not explicitly disabled ($($side[1])): older instances enable them by default"; Recommendation = 'Set them to disabled explicitly.' } }
                else { @{ MinTls = '1.2'; Status = 'Ready'; Current = 'TLS 1.0 / 1.1 / SSL 3.0 disabled'; Finding = "Only TLS 1.2+ ($($side[1])); the minimum can't be raised to 1.3 in API Management"; Recommendation = '' } }
            Add-ResourceCheck -Res $s -Category $CatTls -Service 'API Management' -Setting "Old protocols ($($side[1]))" -A $a -Target 'Disabled' -Tls13 'No' -QuantumRisk $QR_KEX
        }
        if ([string](Get-Prop $cp "$($pre)Ciphers.TripleDes168") -match '^(?i)true$') {
            Add-ResourceCheck -Res $s -Category $CatTls -Service 'API Management' -Setting '3DES cipher' -Target 'Disabled' -QuantumRisk $QR_SYM -A @{ Status = 'Urgent'; Current = 'Enabled'; Finding = 'Triple-DES cipher enabled (weak, 64-bit block)'; Recommendation = 'Disable TripleDes168.' }
        }
    }

    # --- VPN: site-to-site connections and gateways ----------------------------------------
    $CatVpn = 'VPN / IPsec'
    $weakEnc = 'None', 'DES', 'DES3', '3DES'; $okEnc128 = 'AES128', 'GCMAES128', 'AES192', 'GCMAES192'
    $weakInt = 'MD5', 'SHA1'; $weakDh = 'None', 'DHGroup1', 'DHGroup2', 'PFS1', 'PFS2'; $midDh = 'DHGroup14', 'DHGroup2048', 'PFS2048', 'ECP256', 'PFS14'
    foreach ($c in (Get-OfType 'microsoft.network/connections')) {
        $p = Get-Prop $c 'properties'
        if ((Get-Prop $p 'connectionType') -notin 'IPsec', 'Vnet2Vnet') { continue }
        $proto = [string](Get-Prop $p 'connectionProtocol')
        if ($proto -eq 'IKEv1') {
            Add-ResourceCheck -Res $c -Category $CatVpn -Service 'VPN connection' -Setting 'IKE version' -Target 'IKEv2' -QuantumRisk $QR_KEX -A @{ Status = 'Urgent'; Current = 'IKEv1'; Finding = 'IKEv1: legacy protocol'; Recommendation = 'Move the connection to IKEv2 (and a custom IPsec / IKE policy).' }
        }
        $pols = @(Get-List $c 'properties.ipsecPolicies')
        if (-not $pols.Count) {
            Add-ResourceCheck -Res $c -Category $CatVpn -Service 'VPN connection' -Setting 'IPsec / IKE policy' -Target 'Custom: GCMAES256, SHA384, DHGroup24/ECP384, PFS24/ECP384' -QuantumRisk $QR_KEX -A @{
                Status = 'Action'; Current = "Default policy ($(if ($proto) { $proto } else { 'IKEv2' }))"; Finding = 'Default IPsec / IKE proposals: weaker options (e.g. DH group 2, SHA-1, AES-128) stay acceptable for compatibility'
                Recommendation = 'Set a custom IPsec / IKE policy: IKE AES256 / GCMAES256, SHA384, DHGroup24 or ECP384, IPsec GCMAES256, PFS24 or ECP384. Azure VPN doesn''t offer post-quantum key exchange yet; strong DH groups and AES-256 are the best available.' }
            continue
        }
        foreach ($pol in $pols) {
            $vals = [ordered]@{ ikeEncryption = (Get-Prop $pol 'ikeEncryption'); ikeIntegrity = (Get-Prop $pol 'ikeIntegrity'); dhGroup = (Get-Prop $pol 'dhGroup')
                ipsecEncryption = (Get-Prop $pol 'ipsecEncryption'); ipsecIntegrity = (Get-Prop $pol 'ipsecIntegrity'); pfsGroup = (Get-Prop $pol 'pfsGroup') }
            $text = (@($vals.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ')
            $urgent = @(); $action = @()
            foreach ($k in 'ikeEncryption', 'ipsecEncryption') { if ($vals[$k] -in $weakEnc) { $urgent += "$k $($vals[$k])" } elseif ($vals[$k] -in $okEnc128) { $action += "$k $($vals[$k])" } }
            foreach ($k in 'ikeIntegrity', 'ipsecIntegrity') { if ($vals[$k] -in $weakInt) { $urgent += "$k $($vals[$k])" } }
            foreach ($k in 'dhGroup', 'pfsGroup') { if ($vals[$k] -in $weakDh) { $urgent += "$k $($vals[$k])" } elseif ($vals[$k] -in $midDh) { $action += "$k $($vals[$k])" } }
            $a = if ($urgent.Count) { @{ Status = 'Urgent'; Current = $text; Finding = "Weak algorithms: $($urgent -join ', ')"; Recommendation = 'Use AES256 / GCMAES256, SHA256+ (SHA384), DHGroup24 or ECP384 and PFS24 or ECP384.' } }
                elseif ($action.Count) { @{ Status = 'Action'; Current = $text; Finding = "Below the strongest options: $($action -join ', ')"; Recommendation = 'Move to AES-256 (GCMAES256) and DHGroup24 / ECP384 for IKE and PFS: AES-256 stays quantum-resistant, and stronger DH groups raise the bar for recorded traffic.' } }
                else { @{ Status = 'Ready'; Current = $text; Finding = 'Strongest IPsec / IKE options Azure offers'; Recommendation = 'Watch for post-quantum key exchange (ML-KEM in IKEv2) support in Azure VPN Gateway.' } }
            Add-ResourceCheck -Res $c -Category $CatVpn -Service 'VPN connection' -Setting 'IPsec / IKE policy' -A $a -Target 'GCMAES256, SHA384, DHGroup24/ECP384' -QuantumRisk $QR_KEX
        }
    }
    foreach ($gw in (Get-OfType 'microsoft.network/virtualnetworkgateways')) {
        $p = Get-Prop $gw 'properties'
        if ((Get-Prop $p 'gatewayType') -ne 'Vpn') { continue }
        $sku = [string](Get-Path $p 'sku.name')
        if ($sku -eq 'Basic') {
            Add-ResourceCheck -Res $gw -Category $CatVpn -Service 'VPN gateway' -Setting 'SKU' -Target 'VpnGw1AZ or higher' -QuantumRisk $QR_KEX -A @{ Status = 'Action'; Current = 'Basic'; Finding = 'Basic SKU: no custom IPsec / IKE policies or IKEv2 point-to-site'; Recommendation = 'Move to a VpnGw SKU so strong custom IPsec / IKE policies can be set.' }
        }
        $vc = Get-Prop $p 'vpnClientConfiguration'
        if (-not $vc) { continue }
        $protos = @(Get-List $vc 'vpnClientProtocols')
        if ($protos -contains 'SSTP') {
            Add-ResourceCheck -Res $gw -Category $CatVpn -Service 'VPN gateway' -Setting 'Point-to-site protocols' -Target 'OpenVPN / IKEv2' -QuantumRisk $QR_KEX -A @{ Status = 'Plan'; Current = ($protos -join ', '); Finding = 'SSTP (Windows-only, older TLS stack) enabled'; Recommendation = 'Prefer OpenVPN (TLS 1.2 / 1.3) or IKEv2 for point-to-site clients.' }
        }
        foreach ($rc in (Get-List $vc 'vpnClientRootCertificates')) {
            $ci = Get-CertificateInfo ([string](Get-Path $rc 'properties.publicCertData'))
            if (-not $ci) { Add-NotChecked -Res $gw -Category 'Keys & certificates' -Service 'VPN gateway' -Setting "P2S root certificate $($rc.name)" -Reason "Couldn't parse the certificate"; continue }
            $a = Get-KeyAssessment -Algorithm $ci.Algorithm -KeySize $ci.KeySize -Signature $ci.Signature -Expires $ci.NotAfter -What 'root certificate'
            Add-ResourceCheck -Res $gw -Category 'Keys & certificates' -Service 'VPN gateway' -Setting "P2S root certificate $($rc.name)" -A $a -Target 'RSA 3072+ / EC P-384, SHA-256+' -QuantumRisk $QR_SIG `
                -Algorithm "$($a.Desc), $($ci.Signature)" -Expires (Format-Date $ci.NotAfter) -Detail $ci.Subject
        }
    }

    # --- Key Vault keys (management plane) and certificates (optional, data plane) ---------
    $CatKeys = 'Keys & certificates'
    foreach ($kv in (Get-OfType 'microsoft.keyvault/vaults')) {
        if ($SkipDetailChecks) { Add-NotChecked -Res $kv -Category $CatKeys -Service 'Key Vault' -Setting 'Keys' -Reason 'Skipped (-SkipDetailChecks)'; continue }
        try { $keys = @(Invoke-RestPaged -Uri "$Arm$($kv.id)/keys?api-version=2023-07-01") }
        catch { Add-NotChecked -Res $kv -Category $CatKeys -Service 'Key Vault' -Setting 'Keys' -Reason "Couldn't list keys: $($_.Exception.Message)"; continue }
        foreach ($key in $keys) {
            $kp = Get-Prop $key 'properties'
            $kty = [string](Get-Prop $kp 'kty'); $size = [int](Get-Prop $kp 'keySize'); $curve = [string](Get-Prop $kp 'curveName')
            if ($kty -match '^EC' -and -not $size -and $curve -match '(\d+)') { $size = [int]$Matches[1]; if ($curve -eq 'P-256K') { $size = 256 } }
            $expUnix = Get-Path $kp 'attributes.exp'
            $exp = if ($expUnix) { [DateTimeOffset]::FromUnixTimeSeconds([long]$expUnix).UtcDateTime } else { $null }
            if ((Get-Path $kp 'attributes.enabled') -eq $false) { continue }
            $rot = [bool](Get-Path $kp 'rotationPolicy.lifetimeActions')
            $alg = if ($kty -match '^RSA') { 'RSA' } elseif ($kty -match '^EC') { 'EC' } elseif ($kty -match '^oct') { 'oct' } else { $kty }
            $a = Get-KeyAssessment -Algorithm $alg -KeySize $size -Expires $exp -What 'key' -Rotates:$rot
            Add-ResourceCheck -Res $kv -Category $CatKeys -Service 'Key Vault key' -Name "$($kv.name)/$($key.name)" -Setting 'Key type and size' -A $a -Target 'RSA 3072+ / EC P-384 (ML-KEM / ML-DSA when supported)' `
                -QuantumRisk $(if ($alg -eq 'oct') { $QR_SYM } else { $QR_SIG }) -Algorithm "$kty $(if ($curve) { $curve } elseif ($size) { $size })".Trim() -Expires (Format-Date $exp) `
                -Detail "$(if ($kty -match 'HSM') { 'HSM-backed' } else { 'software-protected' })$(if ($rot) { ', rotation policy set' })"
        }
        if ($IncludeKeyVaultCertificates) {
            $vaultUri = ([string](Get-Path $kv 'properties.vaultUri')).TrimEnd('/')
            if (-not $vaultUri) { continue }
            try {
                $items = @(); $next = "$vaultUri/certificates?api-version=7.4&maxresults=25"
                while ($next) { $pg = Invoke-VaultRest -Uri $next; $items += @(Get-Prop $pg 'value' | Where-Object { $_ }); $next = Get-Prop $pg 'nextLink' }
            } catch {
                $code = Get-HttpCode $_.Exception.Message
                $why = if ($code -eq 403) { 'access denied: needs Key Vault Reader (RBAC) or a list/get certificates access policy, and network access to the vault' } else { $_.Exception.Message }
                Add-NotChecked -Res $kv -Category $CatKeys -Service 'Key Vault' -Setting 'Certificates' -Reason "Couldn't list certificates: $why"; continue
            }
            foreach ($it in $items) {
                $cid = [string](Get-Prop $it 'id'); $cname = ($cid.TrimEnd('/') -split '/')[-1]
                try { $cert = Invoke-VaultRest -Uri "$vaultUri/certificates/$($cname)?api-version=7.4" }
                catch { Add-NotChecked -Res $kv -Category $CatKeys -Service 'Key Vault certificate' -Name "$($kv.name)/$cname" -Setting 'Certificate' -Reason $_.Exception.Message; continue }
                $ci = Get-CertificateInfo ([string](Get-Prop $cert 'cer'))
                if (-not $ci) { Add-NotChecked -Res $kv -Category $CatKeys -Service 'Key Vault certificate' -Name "$($kv.name)/$cname" -Setting 'Certificate' -Reason "Couldn't parse the certificate"; continue }
                $auto = @(Get-Path $cert 'policy.lifetime_actions' | Where-Object { (Get-Path $_ 'action.action_type') -eq 'AutoRenew' }).Count -gt 0
                $a = Get-KeyAssessment -Algorithm $ci.Algorithm -KeySize $ci.KeySize -Signature $ci.Signature -Expires $ci.NotAfter -What 'certificate'
                if ($auto -and $a.Status -eq 'Action' -and $ci.NotAfter -lt $Deprecate112) { $a.Status = 'Plan' }
                if ($auto -and $ci.KeySize -lt 3072 -and $ci.Algorithm -eq 'RSA') { $a.Recommendation += ' Auto-renewal re-uses the policy''s key size: raise it in the certificate policy.' }
                Add-ResourceCheck -Res $kv -Category $CatKeys -Service 'Key Vault certificate' -Name "$($kv.name)/$cname" -Setting 'Certificate key and signature' -A $a -Target 'RSA 3072+ / EC P-384, SHA-256+' `
                    -QuantumRisk $QR_SIG -Algorithm "$($a.Desc), $($ci.Signature)" -Expires (Format-Date $ci.NotAfter) -Detail "$($ci.Subject)$(if ($auto) { ', auto-renews' })"
            }
        }
    }
}

#endregion

#region Entra ID ------------------------------------------------------------------------

if (-not $SkipEntra) {
    $AreaEntra = 'Entra ID'; $CatEntraKeys = 'Keys & certificates'; $CatFederation = 'Federation & certificate-based auth'
    $MsTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
    function Get-GraphError([string]$Message, [string]$Needs) {
        $code = Get-HttpCode $Message
        if ($code -in 401, 403) { return "Access denied: needs $Needs" }
        return $Message
    }

    # --- App registration and enterprise app certificates -------------------------------
    Write-Host 'Reading app and enterprise app certificates (Graph)...' -ForegroundColor Cyan
    $objs = [System.Collections.Generic.List[object]]::new()
    try {
        foreach ($app in (Invoke-GraphPaged -Uri "$Graph/v1.0/applications?`$select=id,appId,displayName,keyCredentials&`$top=999")) {
            if (@(Get-Prop $app 'keyCredentials' | Where-Object { $_ }).Count) { $objs.Add(@{ Kind = 'applications'; Obj = $app }) }
        }
    } catch { Add-NotChecked -Area $AreaEntra -Category $CatEntraKeys -Service 'App registration' -Name 'App registrations' -Setting 'Certificates' -Reason (Get-GraphError $_.Exception.Message 'Application.Read.All') }
    try {
        foreach ($sp in (Invoke-GraphPaged -Uri "$Graph/v1.0/servicePrincipals?`$select=id,appId,displayName,keyCredentials,servicePrincipalType,appOwnerOrganizationId,preferredSingleSignOnMode,preferredTokenSigningKeyThumbprint&`$top=999")) {
            if ((Get-Prop $sp 'servicePrincipalType') -eq 'ManagedIdentity') { continue }
            if ([string](Get-Prop $sp 'appOwnerOrganizationId') -in $MsTenants) { continue }
            if (@(Get-Prop $sp 'keyCredentials' | Where-Object { $_ }).Count) { $objs.Add(@{ Kind = 'servicePrincipals'; Obj = $sp }) }
        }
    } catch { Add-NotChecked -Area $AreaEntra -Category $CatEntraKeys -Service 'Enterprise app' -Name 'Enterprise apps' -Setting 'Certificates' -Reason (Get-GraphError $_.Exception.Message 'Application.Read.All') }
    Write-Host "  $($objs.Count) app(s) / enterprise app(s) with certificates."
    # The certificate itself (keyCredentials.key) is only returned when one object is read with $select
    $reqs = @(for ($i = 0; $i -lt $objs.Count; $i++) { @{ Id = "k$i"; Url = "/$($objs[$i].Kind)/$($objs[$i].Obj.id)?`$select=id,keyCredentials" } })
    $resp = if ($reqs.Count) { Invoke-GraphBatch -Requests $reqs } else { @{} }
    for ($i = 0; $i -lt $objs.Count; $i++) {
        $o = $objs[$i]; $isSp = $o.Kind -eq 'servicePrincipals'
        $name = [string](Get-Prop $o.Obj 'displayName')
        $svc = if ($isSp) { 'Enterprise app' } else { 'App registration' }
        $r = $resp["k$i"]
        $creds = @(if ($r -and $r.Status -eq 200) { Get-Prop $r.Body 'keyCredentials' | Where-Object { $_ } })
        if (-not $creds.Count) { $creds = @(Get-Prop $o.Obj 'keyCredentials' | Where-Object { $_ }) }
        $seen = @{}
        foreach ($cred in $creds) {
            $thumb = [string](Get-Prop $cred 'customKeyIdentifier'); $kid = [string](Get-Prop $cred 'keyId')
            $dedupe = if ($thumb) { $thumb } else { $kid }
            $usages = @($creds | Where-Object { [string](Get-Prop $_ 'customKeyIdentifier') -eq $thumb -and $thumb } | ForEach-Object { [string](Get-Prop $_ 'usage') })
            if ($seen.ContainsKey($dedupe)) { continue }; $seen[$dedupe] = $true
            $purpose = if ($isSp -and ($usages -contains 'Sign' -or (Get-Prop $cred 'usage') -eq 'Sign')) { 'SAML / token signing certificate' }
                elseif ((Get-Prop $cred 'usage') -eq 'Encrypt') { 'Token encryption certificate' } else { 'Authentication certificate' }
            $setting = "$purpose$(if (Get-Prop $cred 'displayName') { " ($(Get-Prop $cred 'displayName'))" })"
            $ci = Get-CertificateInfo ([string](Get-Prop $cred 'key'))
            if (-not $ci) {
                $why = if ($r -and $r.Status -in 401, 403) { 'Access denied reading the certificate: needs Application.Read.All' } else { "The certificate data wasn't returned, so its algorithm can't be checked" }
                Add-Check -Area $AreaEntra -Category $CatEntraKeys -Service $svc -Name $name -ResourceId ([string]$o.Obj.id) -Setting $setting -Status 'Not checked' -Finding $why -Expires (Format-Date (ConvertTo-UtcDate (Get-Prop $cred 'endDateTime')))
                continue
            }
            $a = Get-KeyAssessment -Algorithm $ci.Algorithm -KeySize $ci.KeySize -Signature $ci.Signature -Expires $ci.NotAfter -What 'certificate'
            if ($ci.NotAfter -lt [datetime]::UtcNow) { $a.Finding = "Expired $($ci.NotAfter.ToString('yyyy-MM-dd')). $($a.Finding)"; if ($a.Status -eq 'Ready') { $a.Status = 'Plan' }; $a.Recommendation = "Remove the expired certificate. $($a.Recommendation)".Trim() }
            if ($purpose -like 'SAML*' -and $ci.KeySize -eq 2048 -and $ci.Algorithm -eq 'RSA') { $a.Recommendation += ' Entra creates 2048-bit SAML signing certificates; renew with a longer key if the application supports it, and confirm it signs with SHA-256 (not SHA-1).' }
            Add-Check -Area $AreaEntra -Category $CatEntraKeys -Service $svc -Name $name -ResourceId ([string]$o.Obj.id) -Setting $setting -Current $a.Desc -Target 'RSA 3072+ / EC P-384, SHA-256+' -Status $a.Status `
                -QuantumRisk $QR_SIG -Algorithm "$($a.Desc), $($ci.Signature)" -Expires (Format-Date $ci.NotAfter) -Finding $a.Finding -Recommendation $a.Recommendation `
                -Detail "AppId $([string](Get-Prop $o.Obj 'appId')); $($ci.Subject)$(if ($ci.SelfSigned) { ' (self-signed)' })"
        }
    }

    # --- Federated domains: token signing certificates ----------------------------------
    Write-Host 'Reading federated domains...' -ForegroundColor Cyan
    try {
        $doms = @(Invoke-GraphPaged -Uri "$Graph/v1.0/domains?`$select=id,authenticationType,isVerified" | Where-Object { (Get-Prop $_ 'authenticationType') -eq 'Federated' })
        foreach ($d in $doms) {
            try { $fed = @(Get-Prop (Invoke-Rest -Uri "$Graph/v1.0/domains/$($d.id)/federationConfiguration") 'value' | Where-Object { $_ }) }
            catch { Add-NotChecked -Area $AreaEntra -Category $CatFederation -Service 'Federated domain' -Name ([string]$d.id) -Setting 'Token signing certificate' -Reason (Get-GraphError $_.Exception.Message 'Domain.Read.All (or Directory.Read.All)'); continue }
            foreach ($f in $fed) {
                foreach ($which in @(@('signingCertificate', 'Token signing certificate'), @('nextSigningCertificate', 'Next token signing certificate'))) {
                    $b64 = [string](Get-Prop $f $which[0])
                    if (-not $b64) { continue }
                    $ci = Get-CertificateInfo $b64
                    if (-not $ci) { Add-NotChecked -Area $AreaEntra -Category $CatFederation -Service 'Federated domain' -Name ([string]$d.id) -Setting $which[1] -Reason "Couldn't parse the certificate"; continue }
                    $a = Get-KeyAssessment -Algorithm $ci.Algorithm -KeySize $ci.KeySize -Signature $ci.Signature -Expires $ci.NotAfter -What 'token signing certificate'
                    $a.Recommendation = "$($a.Recommendation) Consider moving the domain to cloud authentication (password hash sync / pass-through / CBA): Microsoft then manages the signing keys.".Trim()
                    Add-Check -Area $AreaEntra -Category $CatFederation -Service 'Federated domain' -Name ([string]$d.id) -Setting $which[1] -Current $a.Desc -Target 'RSA 3072+, SHA-256+' -Status $a.Status -QuantumRisk $QR_SIG `
                        -Algorithm "$($a.Desc), $($ci.Signature)" -Expires (Format-Date $ci.NotAfter) -Finding $a.Finding -Recommendation $a.Recommendation `
                        -Detail "Issuer URI $(Get-Prop $f 'issuerUri'); protocol $(Get-Prop $f 'preferredAuthenticationProtocol')"
                }
            }
        }
        Write-Host "  $($doms.Count) federated domain(s)."
    } catch { Add-NotChecked -Area $AreaEntra -Category $CatFederation -Service 'Federated domain' -Name 'Domains' -Setting 'Token signing certificates' -Reason (Get-GraphError $_.Exception.Message 'Domain.Read.All (or Directory.Read.All)') }

    # --- Certificate-based authentication: trusted certificate authorities -------------------
    Write-Host 'Reading certificate-based authentication CAs...' -ForegroundColor Cyan
    $cas = [System.Collections.Generic.List[object]]::new()
    $caErr = $null
    try {
        $org = @(Invoke-GraphPaged -Uri "$Graph/v1.0/organization?`$select=id")[0]
        foreach ($cfg in @(Get-Prop (Invoke-Rest -Uri "$Graph/v1.0/organization/$($org.id)/certificateBasedAuthConfiguration") 'value' | Where-Object { $_ })) {
            foreach ($ca in @(Get-Prop $cfg 'certificateAuthorities' | Where-Object { $_ })) { $cas.Add(@{ Cert = [string](Get-Prop $ca 'certificate'); Root = [bool](Get-Prop $ca 'isRootAuthority'); Store = 'Tenant CA store' }) }
        }
    } catch { $caErr = Get-GraphError $_.Exception.Message 'Organization.Read.All (or Directory.Read.All)' }
    try {
        # Newer PKI-based CA store (beta)
        foreach ($pki in @(Invoke-GraphPaged -Uri "$Graph/beta/directory/publicKeyInfrastructure/certificateBasedAuthConfigurations")) {
            foreach ($ca in @(Invoke-GraphPaged -Uri "$Graph/beta/directory/publicKeyInfrastructure/certificateBasedAuthConfigurations/$($pki.id)/certificateAuthorities")) {
                $cas.Add(@{ Cert = [string](Get-Prop $ca 'certificate'); Root = ([string](Get-Prop $ca 'certificateAuthorityType') -eq 'root'); Store = "PKI '$(Get-Prop $pki 'displayName')'" })
            }
        }
    } catch { }   # not available in every tenant / API version
    if ($caErr -and -not $cas.Count) { Add-NotChecked -Area $AreaEntra -Category $CatFederation -Service 'CBA certificate authority' -Name 'Certificate authorities' -Setting 'Trusted CAs' -Reason $caErr }
    $seenCa = @{}
    foreach ($ca in $cas) {
        $ci = Get-CertificateInfo $ca.Cert
        if (-not $ci) { continue }
        if ($seenCa.ContainsKey($ci.Thumbprint)) { continue }; $seenCa[$ci.Thumbprint] = $true
        $a = Get-KeyAssessment -Algorithm $ci.Algorithm -KeySize $ci.KeySize -Signature $ci.Signature -Expires $ci.NotAfter -What 'CA certificate'
        if ($ca.Root -and $ci.SelfSigned -and $ci.Signature -match '(?i)sha1' ) { $a.Finding = "Self-signed root signed with SHA-1 ($($ci.NotAfter.ToString('yyyy-MM-dd'))): the root's own signature matters less, but SHA-1 suggests an old PKI"; $a.Status = 'Action' }
        Add-Check -Area $AreaEntra -Category $CatFederation -Service 'CBA certificate authority' -Name ($ci.Subject -replace '^CN=', '' -replace ',.*$', '') -Setting "$(if ($ca.Root) { 'Root' } else { 'Intermediate' }) CA ($($ca.Store))" -Current $a.Desc `
            -Target 'RSA 3072+ / EC P-384, SHA-256+' -Status $a.Status -QuantumRisk $QR_SIG -Algorithm "$($a.Desc), $($ci.Signature)" -Expires (Format-Date $ci.NotAfter) `
            -Finding $a.Finding -Recommendation "$($a.Recommendation) User certificates issued under this CA follow its key strength: plan the PKI's post-quantum migration with it.".Trim() -Detail $ci.Subject
    }
    Write-Host "  $($seenCa.Count) certificate authorit$(if ($seenCa.Count -eq 1) { 'y' } else { 'ies' })."
}

#endregion

#region Output --------------------------------------------------------------------------

$rows = [System.Collections.Generic.List[object]]::new()
foreach ($c in ($checks | Sort-Object { -$StatusRank[$_.Status] }, Area, Category, Service, ResourceName)) { $rows.Add($c) }
$scopeText = if ($SkipAzure) { 'Entra ID only' } elseif ($ManagementGroupId) { "Management group $ManagementGroupId" } elseif ($SubscriptionId) { "$($subs.Count) selected subscription(s)" } else { "All $($subs.Count) subscription(s) in the tenant" }
$summaryRows = @(foreach ($s in $subs) { @{ Id = $s.subscriptionId; Name = $s.displayName; Key = $s.subscriptionId.ToLowerInvariant(); Area = 'Azure' } })
if (-not $SkipEntra) { $summaryRows += @{ Id = $TenantId; Name = 'Entra ID tenant'; Key = 'entra'; Area = 'Entra ID' } }
foreach ($s in $summaryRows) {
    $st = $subStats[$s.Key]
    $rows.Add([pscustomobject][ordered]@{
        RecordType = 'Subscription'; Area = $s.Area; Category = ''; Service = ''; ResourceName = ''; Setting = ''; CurrentValue = ''; Target = ''; Status = ''; Tls13Minimum = ''; MinTls = ''
        QuantumRisk = ''; Algorithm = ''; Expires = ''; Finding = ''; Recommendation = ''; Detail = ''; ResourceGroup = ''
        SubscriptionId = $(if ($s.Area -eq 'Azure') { $s.Id } else { '' }); SubscriptionName = $s.Name; Location = ''; ResourceId = $(if ($s.Area -eq 'Azure') { "/subscriptions/$($s.Id)" } else { "tenant/$($s.Id)" })
        ChecksMade = $st.Checks; OpenItems = $st.Open; Errors = ($st.Errors -join ' | '); Scope = $scopeText; ReportGeneratedUtc = $reportTime
    })
}

Write-Host 'Checks:' -ForegroundColor Cyan
foreach ($g in ($checks | Group-Object Status | Sort-Object { -$StatusRank[$_.Name] })) { Write-Host ("  {0,-12} {1}" -f $g.Name, $g.Count) }

if ($OutputPath) {
    $rows | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Host "Report exported to $((Resolve-Path $OutputPath).Path)" -ForegroundColor Green
} else {
    $rows | Where-Object RecordType -eq 'Check'
}

#endregion
