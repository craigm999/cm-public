<#
.SYNOPSIS
    Exports Entra ID sign-ins with the Conditional Access outcome of every policy, the conditions
    that did or didn't match, and whether the sign-in came from a trusted location.

.DESCRIPTION
    For each sign-in in the period (interactive by default, optionally non-interactive) the
    report records:

      * who, which app / resource, result (success / interrupted for MFA etc. / failure) and the
        error, client app (browser, mobile / desktop, legacy protocols), device and risk;
      * where from: IP, country / city, and the location trust - Trusted (a trusted named
        location), Named (a named location that isn't trusted) or Untrusted - taken from the
        sign-in's network location details, or by matching the IP against your IP named
        locations when those aren't recorded;
      * every Conditional Access policy's result for that sign-in (applied and satisfied, failed
        / blocked, not applied, report-only outcomes) with the conditions that were satisfied
        and not satisfied (e.g. a policy not applied because the location condition excluded
        trusted locations).

    It also exports the policies themselves (state, users, apps, locations, client apps,
    platforms, grant and session controls, in plain language) and the named locations, so the
    dashboard can explain each result and show the gaps: successful sign-ins no enforced policy
    applied to, single-factor sign-ins from untrusted locations, sign-ins covered only by
    report-only policies, and legacy authentication.

    Output is one CSV with these kinds of row (RecordType):
      SignIn    one row per sign-in. Policies holds every policy's result, encoded as
                <policy index>|<result>|<conditions satisfied>|<conditions not satisfied>
                separated by ';' (result: S applied, F failed, N not applied, RS / RF / RN / RI
                report-only success / failure / not applied / interrupted).
      Policy    one row per Conditional Access policy (PolicyIndex matches the above).
      Location  one row per named location.
      Summary   the period, filters and counts (incl. whether the sign-in limit was reached).

    Load it into SignInPolicyDashboard.html (same folder).

    REQUIREMENTS
      * Microsoft.Graph.Authentication module.
      * AuditLog.Read.All, Policy.Read.All and Directory.Read.All (delegated: Reports Reader /
        Security Reader / Global Reader, or an app / managed identity with those application
        permissions). Sign-in logs need Entra ID P1 or P2; they're kept for 30 days.
      * The condition details come from the Microsoft Graph beta sign-in API.

.PARAMETER TenantId
    Tenant to connect to.

.PARAMETER Hours
    How many hours of sign-ins to read (1-720). Default 24.

.PARAMETER IncludeNonInteractive
    Also read non-interactive sign-ins (token refreshes etc.). These can be 10-100x as many as
    interactive ones, so use a short period or a high -MaxSignIns.

.PARAMETER UserPrincipalName
    Only these users.

.PARAMETER AppId
    Only sign-ins to these applications (client app IDs).

.PARAMETER MaxSignIns
    Stop after this many sign-ins (newest first). Default 25000. The Summary row says when the
    limit was reached, so the period isn't fully covered.

.PARAMETER OutputPath
    CSV to write.

.EXAMPLE
    .\Get-EntraSignInPolicyReport.ps1 -Hours 24 -OutputPath .\signins.csv

.EXAMPLE
    .\Get-EntraSignInPolicyReport.ps1 -Hours 168 -UserPrincipalName alice@contoso.com, bob@contoso.com -IncludeNonInteractive -OutputPath .\signins.csv
#>
[CmdletBinding()]
param(
    [string]$TenantId,
    [ValidateRange(1, 720)][int]$Hours = 24,
    [switch]$IncludeNonInteractive,
    [string[]]$UserPrincipalName,
    [string[]]$AppId,
    [ValidateRange(1, 1000000)][int]$MaxSignIns = 25000,
    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

#region Helpers ---------------------------------------------------------------

function Invoke-GraphPaged {
    param([Parameter(Mandatory)][string]$Uri)
    $next = $Uri
    while ($next) {
        $response = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType Hashtable
        if ($response.ContainsKey('value')) { foreach ($item in $response['value']) { $item } }
        $next = if ($response.ContainsKey('@odata.nextLink')) { $response['@odata.nextLink'] } else { $null }
    }
}

function Get-Prop {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}
function Get-Path($Object, [string]$Path) { $o = $Object; foreach ($p in $Path -split '\.') { if ($null -eq $o) { return $null }; $o = Get-Prop $o $p }; $o }
function Get-List($Object, [string]$Name) { @(Get-Prop $Object $Name | Where-Object { $null -ne $_ -and "$_" -ne '' }) }

function Invoke-GraphBatch {
    <# GET requests through JSON batching (20 per batch) with retries. id -> relative url in, id -> response out. #>
    param([hashtable]$Requests)
    $out = @{}
    $ids = @($Requests.Keys)
    for ($i = 0; $i -lt $ids.Count; $i += 20) {
        $chunk = @($ids[$i..([math]::Min($i + 19, $ids.Count - 1))])
        for ($attempt = 1; $chunk.Count -and $attempt -le 5; $attempt++) {
            $body = @{ requests = @($chunk | ForEach-Object { @{ id = $_; method = 'GET'; url = $Requests[$_] } }) } | ConvertTo-Json -Depth 5
            $resp = Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/$batch' -Body $body -ContentType 'application/json' -OutputType Hashtable
            $retry = @(); $wait = 0
            foreach ($r in $resp['responses']) {
                $status = [int]$r['status']
                if ($status -eq 429 -or $status -ge 500) {
                    $retry += [string]$r['id']
                    $ra = Get-Prop (Get-Prop $r 'headers') 'Retry-After'
                    $wait = [math]::Max($wait, $(if ($ra) { [int]$ra } else { 5 }))
                } else { $out[[string]$r['id']] = $r }
            }
            $chunk = $retry
            if ($chunk.Count) { Start-Sleep -Seconds $wait }
        }
    }
    return $out
}

function Format-Date($d) { if ($d) { ([datetime]$d).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' } }

function Test-IpInCidr {
    <# IPv4 or IPv6 address in a CIDR range. #>
    param([System.Net.IPAddress]$Ip, [string]$Cidr)
    $parts = $Cidr -split '/'
    $net = $null
    if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$net) -or $net.AddressFamily -ne $Ip.AddressFamily) { return $false }
    $bits = if ($parts.Count -gt 1) { [int]$parts[1] } else { $net.GetAddressBytes().Count * 8 }
    $a = $Ip.GetAddressBytes(); $b = $net.GetAddressBytes()
    for ($i = 0; $bits -gt 0; $i++) {
        $mask = if ($bits -ge 8) { 0xFF } else { (0xFF -shl (8 - $bits)) -band 0xFF }
        if (($a[$i] -band $mask) -ne ($b[$i] -band $mask)) { return $false }
        $bits -= 8
    }
    return $true
}

#endregion

#region Codes -------------------------------------------------------------------

# Policy result per sign-in -> short code used in the Policies column
$ResultCode = @{
    success = 'S'; failure = 'F'; notApplied = 'N'
    reportOnlySuccess = 'RS'; reportOnlyFailure = 'RF'; reportOnlyNotApplied = 'RN'; reportOnlyInterrupted = 'RI'
}
# Conditional Access conditions -> short names
$CondName = @{
    application = 'app'; users = 'users'; devicePlatform = 'platform'; location = 'location'; clientType = 'clientApp'
    signInRisk = 'signInRisk'; userRisk = 'userRisk'; time = 'time'; deviceState = 'device'; client = 'client'
    ipAddressSeenByAzureAD = 'ip'; ipAddressSeenByResourceProvider = 'ip'; servicePrincipals = 'servicePrincipal'
    servicePrincipalRisk = 'spRisk'; authenticationFlows = 'authFlow'; insiderRisk = 'insiderRisk'
}
function Format-Conditions($Value) {
    $names = @(@("$Value" -split '[,\s]+') | Where-Object { $_ -and $_ -ne 'none' } | ForEach-Object { if ($CondName.ContainsKey($_)) { $CondName[$_] } else { $_ } } | Select-Object -Unique)
    return ($names -join '+')
}

# Errors that mean "more was asked of the user" rather than a failure
$InterruptCodes = @(50074, 50076, 50079, 50072, 50097, 50125, 50140, 50158, 50199, 53004, 81010, 81012, 16000, 16003)
$CaBlockCodes = @(53000, 53001, 53002, 53003, 530032, 530034, 530035, 530003, 530002)

$SpecialUsers = @{ All = 'All users'; None = 'None'; GuestsOrExternalUsers = 'All guests and external users' }
$SpecialApps = @{ All = 'All resources'; None = 'None'; Office365 = 'Office 365'; MicrosoftAdminPortals = 'Microsoft Admin Portals' }
$GrantNames = @{ block = 'Block'; mfa = 'MFA'; compliantDevice = 'Compliant device'; domainJoinedDevice = 'Hybrid joined device'
    approvedApplication = 'Approved client app'; compliantApplication = 'App protection policy'; passwordChange = 'Password change'; riskRemediation = 'Risk remediation' }

#endregion

#region Connect -------------------------------------------------------------------

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    throw 'Microsoft.Graph.Authentication module not found. Install it with: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
}
Import-Module Microsoft.Graph.Authentication

$requiredScopes = @('AuditLog.Read.All', 'Policy.Read.All', 'Directory.Read.All')
$context = Get-MgContext
$needConnect = -not $context -or ($TenantId -and $context.TenantId -ne $TenantId)
if (-not $needConnect -and $context.PSObject.Properties['AuthType'] -and "$($context.AuthType)" -eq 'Delegated') {
    $have = @($context.Scopes | Where-Object { $_ })
    $missing = @($requiredScopes | Where-Object { $_ -notin $have -and ($_ -replace '\.Read\.', '.ReadWrite.') -notin $have })
    if ($missing.Count) { Write-Host "Current Graph session is missing $($missing -join ', '); reconnecting." -ForegroundColor Yellow; $needConnect = $true }
}
if ($needConnect) {
    $p = @{ Scopes = $requiredScopes; NoWelcome = $true }
    if ($TenantId) { $p.TenantId = $TenantId }
    Connect-MgGraph @p
}

#endregion

#region Named locations and policies -----------------------------------------------

$now = [datetime]::UtcNow
$start = $now.AddHours(-$Hours)
$reportTime = Format-Date $now

Write-Host 'Reading named locations...' -ForegroundColor Cyan
$locations = [ordered]@{}   # id -> @{ Name; Type; Trusted; Ranges; Countries }
foreach ($l in (Invoke-GraphPaged 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations')) {
    $isIp = [string](Get-Prop $l '@odata.type') -like '*ipNamedLocation'
    $locations[[string]$l['id']] = @{
        Name = [string]$l['displayName']; Type = $(if ($isIp) { 'IP ranges' } else { 'Countries' })
        Trusted = [bool](Get-Prop $l 'isTrusted')
        Ranges = @(Get-List $l 'ipRanges' | ForEach-Object { [string](Get-Prop $_ 'cidrAddress') } | Where-Object { $_ })
        Countries = @(Get-List $l 'countriesAndRegions'); UnknownCountries = [bool](Get-Prop $l 'includeUnknownCountriesAndRegions')
    }
}
Write-Host "  $($locations.Count) named locations ($(@($locations.Values | Where-Object Trusted).Count) trusted)."

Write-Host 'Reading Conditional Access policies...' -ForegroundColor Cyan
$policies = @(Invoke-GraphPaged 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies')
$stateOrder = @{ enabled = 0; enabledForReportingButNotEnforced = 1; disabled = 2 }
$policies = @($policies | Sort-Object { $stateOrder[[string]$_['state']] }, { [string]$_['displayName'] })
Write-Host "  $($policies.Count) policies."

# Names for the users, groups, roles and apps the policies refer to
$names = @{}
$dirIds = @($policies | ForEach-Object {
        $u = Get-Path $_ 'conditions.users'
        foreach ($k in 'includeUsers', 'excludeUsers', 'includeGroups', 'excludeGroups') { Get-List $u $k }
    } | Where-Object { $_ -match '^[0-9a-fA-F-]{36}$' } | Sort-Object -Unique)
for ($i = 0; $i -lt $dirIds.Count; $i += 1000) {
    $chunk = @($dirIds[$i..([math]::Min($i + 999, $dirIds.Count - 1))])
    try {
        $r = Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds' -Body (@{ ids = $chunk } | ConvertTo-Json) -ContentType 'application/json' -OutputType Hashtable
        foreach ($o in $r['value']) { $names[[string]$o['id']] = [string]$(if ($o['userPrincipalName']) { $o['userPrincipalName'] } else { $o['displayName'] }) }
    } catch { Write-Warning "Couldn't resolve some user / group names: $($_.Exception.Message)" }
}
try { foreach ($t in (Invoke-GraphPaged 'https://graph.microsoft.com/v1.0/directoryRoleTemplates?$select=id,displayName')) { $names[[string]$t['id']] = [string]$t['displayName'] } } catch { }
$appIds = @($policies | ForEach-Object { $a = Get-Path $_ 'conditions.applications'; Get-List $a 'includeApplications'; Get-List $a 'excludeApplications' } |
    Where-Object { $_ -match '^[0-9a-fA-F-]{36}$' } | Sort-Object -Unique)
if ($appIds.Count) {
    $req = @{}; foreach ($a in $appIds) { $req[$a] = "/servicePrincipals(appId='$a')?`$select=displayName" }
    $resp = Invoke-GraphBatch $req
    foreach ($k in $resp.Keys) { if ([int]$resp[$k]['status'] -eq 200) { $names[$k] = [string]$resp[$k]['body']['displayName'] } }
}
function Get-Name([string]$Id, [hashtable]$Special) {
    if ($Special -and $Special.ContainsKey($Id)) { return $Special[$Id] }
    if ($names.ContainsKey($Id)) { return $names[$Id] }
    if ($locations.Contains($Id)) { return $locations[$Id].Name }
    if ($Id -eq 'AllTrusted') { return 'All trusted locations' }
    if ($Id -eq 'All') { return 'Any location' }
    if ($Id -eq '00000000-0000-0000-0000-000000000000') { return 'MFA trusted IPs' }
    return $Id
}
function Format-Scope([string[]]$Include, [string[]]$Exclude, [hashtable]$Special) {
    $inc = @($Include | ForEach-Object { Get-Name $_ $Special }); $exc = @($Exclude | ForEach-Object { Get-Name $_ $Special })
    $t = if ($inc.Count) { ($inc | Select-Object -First 8) -join ', ' } else { '' }
    if ($inc.Count -gt 8) { $t += " +$($inc.Count - 8) more" }
    if ($exc.Count) { $t += "; excluding $(($exc | Select-Object -First 8) -join ', ')$(if ($exc.Count -gt 8) { " +$($exc.Count - 8) more" })" }
    return $t
}

$policyIndex = @{}   # policy id -> index
$policyRows = [System.Collections.Generic.List[object]]::new()
function Add-PolicyRow($Id, $Name, $State, [hashtable]$Extra = @{}) {
    $idx = $policyRows.Count + 1
    $policyIndex[$Id] = $idx
    $row = [ordered]@{ RecordType = 'Policy'; PolicyIndex = $idx; PolicyId = $Id; PolicyName = $Name; PolicyState = $State
        PolicyUsers = ''; PolicyApps = ''; PolicyLocations = ''; PolicyExcludesTrusted = ''; PolicyClientApps = ''; PolicyPlatforms = ''; PolicyRisk = ''
        PolicyGrant = ''; PolicySession = '' }
    foreach ($k in $Extra.Keys) { $row[$k] = $Extra[$k] }
    $policyRows.Add($row)
}
foreach ($p in $policies) {
    $c = Get-Prop $p 'conditions'
    $u = Get-Prop $c 'users'; $a = Get-Prop $c 'applications'; $l = Get-Prop $c 'locations'; $pl = Get-Prop $c 'platforms'
    $users = Format-Scope (@(Get-List $u 'includeUsers') + @(Get-List $u 'includeGroups') + @(Get-List $u 'includeRoles')) `
        (@(Get-List $u 'excludeUsers') + @(Get-List $u 'excludeGroups') + @(Get-List $u 'excludeRoles')) $SpecialUsers
    if (Get-Prop $u 'includeGuestsOrExternalUsers') { $users = (@($users, 'Guests / external users') | Where-Object { $_ }) -join ', ' }
    $apps = Format-Scope @(Get-List $a 'includeApplications') @(Get-List $a 'excludeApplications') $SpecialApps
    $ua = @(Get-List $a 'includeUserActions'); if ($ua.Count) { $apps = "User actions: $($ua -join ', ')" }
    $locInc = @(Get-List $l 'includeLocations'); $locExc = @(Get-List $l 'excludeLocations')
    $excludesTrusted = ('AllTrusted' -in $locExc) -or [bool]@($locExc | Where-Object { $locations.Contains($_) -and $locations[$_].Trusted }).Count
    $g = Get-Prop $p 'grantControls'
    $grant = @(Get-List $g 'builtInControls' | ForEach-Object { if ($GrantNames.ContainsKey($_)) { $GrantNames[$_] } else { $_ } })
    $strength = [string](Get-Path $g 'authenticationStrength.displayName'); if ($strength) { $grant += "Auth strength: $strength" }
    $tou = @(Get-List $g 'termsOfUse'); if ($tou.Count) { $grant += 'Terms of use' }
    $op = [string](Get-Prop $g 'operator')
    $s = Get-Prop $p 'sessionControls'
    $session = @()
    if (Get-Path $s 'signInFrequency.isEnabled') { $session += "Sign-in frequency $(Get-Path $s 'signInFrequency.value') $(Get-Path $s 'signInFrequency.type')".Trim() }
    if (Get-Path $s 'persistentBrowser.isEnabled') { $session += "Persistent browser: $(Get-Path $s 'persistentBrowser.mode')" }
    if (Get-Path $s 'cloudAppSecurity.isEnabled') { $session += 'Defender for Cloud Apps' }
    if (Get-Path $s 'applicationEnforcedRestrictions.isEnabled') { $session += 'App enforced restrictions' }
    if (Get-Path $s 'disableResilienceDefaults') { $session += 'Resilience defaults off' }
    Add-PolicyRow ([string]$p['id']) ([string]$p['displayName']) ([string]$p['state']) @{
        PolicyUsers = $users; PolicyApps = $apps
        PolicyLocations = $(if ($locInc.Count -or $locExc.Count) { Format-Scope $locInc $locExc @{} } else { 'Any location (not configured)' })
        PolicyExcludesTrusted = $excludesTrusted
        PolicyClientApps = (@(Get-List $c 'clientAppTypes') -join ', ')
        PolicyPlatforms = $(if ($pl) { Format-Scope @(Get-List $pl 'includePlatforms') @(Get-List $pl 'excludePlatforms') @{ all = 'All platforms' } } else { '' })
        PolicyRisk = ((@(@(Get-List $c 'signInRiskLevels' | ForEach-Object { "sign-in $_" }) + @(Get-List $c 'userRiskLevels' | ForEach-Object { "user $_" }))) -join ', ')
        PolicyGrant = $(if ($grant.Count) { $grant -join $(if ($op -eq 'AND') { ' AND ' } else { ' OR ' }) } else { '' })
        PolicySession = ($session -join '; ')
    }
}

#endregion

#region Sign-ins -----------------------------------------------------------------------

$types = @("t eq 'interactiveUser'") + @(if ($IncludeNonInteractive) { "t eq 'nonInteractiveUser'" })
$filter = "createdDateTime ge $(Format-Date $start) and signInEventTypes/any(t: $($types -join ' or '))"
if ($UserPrincipalName) { $filter += " and ($((@($UserPrincipalName | ForEach-Object { "userPrincipalName eq '$($_ -replace "'", "''")'" })) -join ' or '))" }
if ($AppId) { $filter += " and ($((@($AppId | ForEach-Object { "appId eq '$_'" })) -join ' or '))" }
$uri = "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=$([uri]::EscapeDataString($filter))&`$top=999"

# Trusted / named IP ranges, for sign-ins without network location details
$ipLocations = @($locations.Values | Where-Object { $_.Ranges.Count })

Write-Host "Reading sign-ins since $(Format-Date $start)$(if ($IncludeNonInteractive) { ' (interactive and non-interactive)' } else { ' (interactive)' })..." -ForegroundColor Cyan
$rows = [System.Collections.Generic.List[object]]::new()
$truncated = $false
$next = $uri; $pageNo = 0
while ($next) {
    $pageNo++
    $page = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType Hashtable
    foreach ($s in @($page['value'])) {
        if ($null -eq $s) { continue }
        if ($rows.Count -ge $MaxSignIns) { $truncated = $true; break }
        $err = [int](Get-Path $s 'status.errorCode')
        $caStatus = [string](Get-Prop $s 'conditionalAccessStatus')
        $result = if ($err -eq 0) { 'Success' } elseif ($err -in $InterruptCodes) { 'Interrupted' } else { 'Failure' }
        # An MFA prompt shows as an interrupted sign-in with the policy 'failed' until it's answered: not a block
        $caBlocked = ($err -in $CaBlockCodes) -or ($caStatus -eq 'failure' -and $result -eq 'Failure')

        # Location trust
        $trust = 'Untrusted'; $named = @()
        foreach ($n in (Get-List $s 'networkLocationDetails')) {
            $t = [string](Get-Prop $n 'networkType')
            $named += @(Get-List $n 'networkNames')
            if ($t -in 'trustedNamedLocation', 'trusted') { $trust = 'Trusted' }
            elseif ($t -eq 'namedNetwork' -and $trust -ne 'Trusted') { $trust = 'Named' }
        }
        $ipText = [string](Get-Prop $s 'ipAddress')
        $ip = $null
        if ($trust -eq 'Untrusted' -and $ipLocations.Count -and [System.Net.IPAddress]::TryParse($ipText, [ref]$ip)) {
            foreach ($loc in $ipLocations) {
                if (@($loc.Ranges | Where-Object { Test-IpInCidr $ip $_ }).Count) {
                    $named += $loc.Name
                    if ($loc.Trusted) { $trust = 'Trusted' } elseif ($trust -ne 'Trusted') { $trust = 'Named' }
                }
            }
        }

        # Policy results
        $codes = [System.Collections.Generic.List[string]]::new(); $failedNames = @(); $appliedNames = @(); $roFail = @()
        foreach ($ap in (Get-List $s 'appliedConditionalAccessPolicies')) {
            $res = [string](Get-Prop $ap 'result')
            if (-not $ResultCode.ContainsKey($res)) { continue }   # notEnabled etc.
            $pid_ = [string](Get-Prop $ap 'id')
            if (-not $policyIndex.ContainsKey($pid_)) { Add-PolicyRow $pid_ ([string](Get-Prop $ap 'displayName')) 'deleted' }
            $codes.Add("$($policyIndex[$pid_])|$($ResultCode[$res])|$(Format-Conditions (Get-Prop $ap 'conditionsSatisfied'))|$(Format-Conditions (Get-Prop $ap 'conditionsNotSatisfied'))")
            $nm = [string](Get-Prop $ap 'displayName')
            if ($res -eq 'failure') { $failedNames += $nm } elseif ($res -eq 'success') { $appliedNames += $nm } elseif ($res -in 'reportOnlyFailure', 'reportOnlyInterrupted') { $roFail += $nm }
        }
        $grantCtl = @(Get-List $s 'appliedConditionalAccessPolicies' | Where-Object { (Get-Prop $_ 'result') -in 'success', 'failure' } | ForEach-Object { Get-List $_ 'enforcedGrantControls' } | Sort-Object -Unique)

        $dev = Get-Prop $s 'deviceDetail'; $loc = Get-Prop $s 'location'
        $rows.Add([pscustomobject][ordered]@{
            RecordType = 'SignIn'; Time = [string](Get-Prop $s 'createdDateTime'); Id = [string](Get-Prop $s 'id'); CorrelationId = [string](Get-Prop $s 'correlationId')
            UserPrincipalName = [string](Get-Prop $s 'userPrincipalName'); UserDisplayName = [string](Get-Prop $s 'userDisplayName'); UserId = [string](Get-Prop $s 'userId')
            UserType = [string](Get-Prop $s 'userType'); CrossTenant = [string](Get-Prop $s 'crossTenantAccessType')
            App = [string](Get-Prop $s 'appDisplayName'); AppId = [string](Get-Prop $s 'appId'); Resource = [string](Get-Prop $s 'resourceDisplayName')
            ClientApp = [string](Get-Prop $s 'clientAppUsed'); AuthProtocol = [string](Get-Prop $s 'authenticationProtocol')
            Interactive = [bool](Get-Prop $s 'isInteractive')
            Result = $result; ErrorCode = $err; FailureReason = [string](Get-Path $s 'status.failureReason'); CABlocked = $caBlocked
            CAStatus = $caStatus; AuthRequirement = [string](Get-Prop $s 'authenticationRequirement')
            IpAddress = $ipText; Country = [string](Get-Prop $loc 'countryOrRegion'); City = [string](Get-Prop $loc 'city')
            LocationTrust = $trust; NamedLocations = ((@($named | Where-Object { $_ }) | Sort-Object -Unique) -join '; ')
            DeviceOS = [string](Get-Prop $dev 'operatingSystem'); Browser = [string](Get-Prop $dev 'browser'); DeviceName = [string](Get-Prop $dev 'displayName')
            DeviceCompliant = [bool](Get-Prop $dev 'isCompliant'); DeviceManaged = [bool](Get-Prop $dev 'isManaged'); DeviceTrustType = [string](Get-Prop $dev 'trustType')
            SignInRisk = [string](Get-Prop $s 'riskLevelDuringSignIn'); RiskState = [string](Get-Prop $s 'riskState')
            GrantControls = ($grantCtl -join ', '); AppliedPolicies = (($appliedNames | Sort-Object -Unique) -join '; '); BlockedBy = (($failedNames | Sort-Object -Unique) -join '; ')
            ReportOnlyWouldBlock = (($roFail | Sort-Object -Unique) -join '; '); Policies = ($codes -join ';')
        })
    }
    Write-Host "  page $pageNo : $($rows.Count) sign-ins"
    if ($truncated) { break }
    $next = if ($page.ContainsKey('@odata.nextLink')) { $page['@odata.nextLink'] } else { $null }
}
if ($truncated) { Write-Warning "Stopped at -MaxSignIns ${MaxSignIns}: the oldest part of the period isn't included." }
$oldest = if ($rows.Count) { $rows[$rows.Count - 1].Time } else { '' }

#endregion

#region Output -----------------------------------------------------------------------

# One column set for all record types
$columns = @('RecordType', 'Time', 'Id', 'CorrelationId', 'UserPrincipalName', 'UserDisplayName', 'UserId', 'UserType', 'CrossTenant', 'App', 'AppId', 'Resource',
    'ClientApp', 'AuthProtocol', 'Interactive', 'Result', 'ErrorCode', 'FailureReason', 'CABlocked', 'CAStatus', 'AuthRequirement', 'IpAddress', 'Country', 'City',
    'LocationTrust', 'NamedLocations', 'DeviceOS', 'Browser', 'DeviceName', 'DeviceCompliant', 'DeviceManaged', 'DeviceTrustType', 'SignInRisk', 'RiskState',
    'GrantControls', 'AppliedPolicies', 'BlockedBy', 'ReportOnlyWouldBlock', 'Policies',
    'PolicyIndex', 'PolicyId', 'PolicyName', 'PolicyState', 'PolicyUsers', 'PolicyApps', 'PolicyLocations', 'PolicyExcludesTrusted', 'PolicyClientApps', 'PolicyPlatforms', 'PolicyRisk', 'PolicyGrant', 'PolicySession',
    'LocationName', 'LocationType', 'LocationTrusted', 'LocationRanges',
    'PeriodStartUtc', 'PeriodEndUtc', 'OldestSignInUtc', 'SignInCount', 'MaxSignIns', 'Truncated', 'IncludesNonInteractive', 'Filters', 'ReportGeneratedUtc')
$blank = [ordered]@{}; foreach ($c in $columns) { $blank[$c] = '' }
function New-Row([System.Collections.IDictionary]$Values) {
    $r = [ordered]@{}; foreach ($c in $columns) { $r[$c] = $blank[$c] }
    foreach ($k in $Values.Keys) { $r[$k] = $Values[$k] }
    $r.ReportGeneratedUtc = $reportTime
    [pscustomobject]$r
}

$out = [System.Collections.Generic.List[object]]::new()
$filters = @(@(if ($UserPrincipalName) { "users: $($UserPrincipalName -join ', ')" }) + @(if ($AppId) { "apps: $($AppId -join ', ')" })) -join '; '
$out.Add((New-Row ([ordered]@{ RecordType = 'Summary'; PeriodStartUtc = (Format-Date $start); PeriodEndUtc = $reportTime; OldestSignInUtc = $oldest; SignInCount = $rows.Count
    MaxSignIns = $MaxSignIns; Truncated = $truncated; IncludesNonInteractive = [bool]$IncludeNonInteractive; Filters = $filters })))
foreach ($p in $policyRows) { $out.Add((New-Row $p)) }
foreach ($k in $locations.Keys) {
    $l = $locations[$k]
    $out.Add((New-Row ([ordered]@{ RecordType = 'Location'; Id = $k; LocationName = $l.Name; LocationType = $l.Type; LocationTrusted = $l.Trusted
        LocationRanges = $(if ($l.Type -eq 'IP ranges') { ($l.Ranges | Select-Object -First 50) -join ', ' } else { ($l.Countries -join ', ') + $(if ($l.UnknownCountries) { ', unknown' }) }) })))
}
foreach ($r in $rows) { $vals = [ordered]@{}; foreach ($p in $r.PSObject.Properties) { $vals[$p.Name] = $p.Value }; $out.Add((New-Row $vals)) }

$ok = @($rows | Where-Object Result -eq 'Success')
Write-Host "Sign-ins: $($rows.Count) ($($ok.Count) successful, $(@($rows | Where-Object CABlocked).Count) blocked by Conditional Access)." -ForegroundColor Cyan
Write-Host "  Successful with no enforced policy applied: $(@($ok | Where-Object { $_.CAStatus -eq 'notApplied' }).Count)"
Write-Host "  From untrusted locations: $(@($rows | Where-Object LocationTrust -eq 'Untrusted').Count)"

if ($OutputPath) {
    $out | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Host "Report exported to $((Resolve-Path $OutputPath).Path)" -ForegroundColor Green
} else {
    $rows
}

#endregion
