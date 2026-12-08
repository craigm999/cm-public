<#
.SYNOPSIS
    Reports App Registrations and Enterprise Applications (service principals) in an
    Entra ID (Azure AD) tenant with their last sign-in date and assigned owner(s).

.DESCRIPTION
    Uses Microsoft Graph to collect:
      * App registrations       (GET /v1.0/applications, owners expanded)
      * Enterprise applications (GET /v1.0/servicePrincipals, owners expanded)
      * Sign-in activity        (GET /beta/reports/servicePrincipalSignInActivities)

    The sign-in activity report records the most recent sign-in for every app across
    all sign-in methods:
      * Delegated (user) sign-ins where the app was the client
      * Delegated (user) sign-ins where the app was the resource
      * App-only (client credentials) sign-ins where the app was the client
      * App-only (client credentials) sign-ins where the app was the resource
    "LastSignIn" in the output is the most recent of all of these, and
    "LastSignInType" tells you which method it was.

    Sign-in activity is keyed by appId, so an app registration is reported with the
    sign-in activity of its service principal in this tenant.

    For each app it also works out (unless -SkipPermissions):
      * API permissions: application permissions granted (app role assignments), delegated
        permissions granted (admin or user consent), and those requested on the app
        registration but not granted. Each is rated Critical / High / Medium / Low by what
        it allows (e.g. RoleManagement.ReadWrite.Directory or Mail.ReadWrite as an application
        permission is high impact; User.Read delegated isn't).
      * A privilege risk (the highest-rated permission) and an over-privilege assessment:
        high-impact permissions on an app that's unused, application permissions with no
        app-only sign-ins, admin-consented delegated permissions nobody signs in with, third-
        party apps holding high-impact application permissions, secrets on high-privilege
        apps, user owners of apps with critical permissions. Graph doesn't record which
        individual permission an app uses, so these are indicators to review.
      * Purpose (broad indicators): SAML SSO, password SSO, OIDC / OAuth SSO, web app, single-
        page app, mobile / desktop app, App Proxy, SCIM provisioning, background service
        (app-only), API, managed identity.

    Each owner's account status is also checked (via Graph JSON batching) so that
    apps whose owners are disabled can be identified (DisabledOwnerCount,
    DisabledOwners and AllOwnersDisabled columns).

    When exported to CSV, dates are written as ISO 8601 UTC. The CSV can be loaded
    into AppSignInDashboard.html (in the same folder) to visualise it.

    REQUIREMENTS
      * Microsoft.Graph.Authentication module
          Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
      * Delegated (or application) permissions:
          Application.Read.All, Directory.Read.All, AuditLog.Read.All
          (+ Synchronization.Read.All to see SCIM provisioning)
      * Entra ID P1 or P2 licence (needed for the sign-in activity report)
      * A role that can read sign-in reports, e.g. Reports Reader, Security Reader
        or Global Reader.

.PARAMETER TenantId
    Tenant ID or domain to connect to. Optional when already connected.

.PARAMETER Type
    What to report on: All (default), AppRegistrations or EnterpriseApps.

.PARAMETER IncludeMicrosoftApps
    Include Microsoft first-party service principals (owned by the Microsoft
    services tenant). These are excluded by default as there are usually hundreds.

    Microsoft apps that are still in the report are marked in the MicrosoftApp and
    MicrosoftAppReason columns, as they shouldn't be deleted or disabled:
    'First-party' for apps Microsoft publishes that show up anyway (known Microsoft app
    IDs, apps from other Microsoft tenants), 'Microsoft service' for apps in your tenant
    that a Microsoft service created and manages: apps owned by a Microsoft service
    principal (such as SharePoint Online's "Workflow" app) and well-known ones such as the
    SharePoint Online Client Extensibility principal, P2P Server or the Entra Connect sync app.

.PARAMETER IncludeManagedIdentities
    Include managed identity service principals. Excluded by default.

.PARAMETER ExcludeCopilotStudio
    Leave out apps created by Microsoft Copilot Studio (formerly Power Virtual Agents).
    Without this switch they are included and marked in the IsCopilotStudio and
    CopilotStudioSignal columns, so they can also be filtered in the dashboard.

    Detection follows Microsoft's guidance: Copilot Studio stamps tags on the service
    principals it creates (AgentCreatedBy:CopilotStudio, power-virtual-agents-<agentId>,
    AIAgentBuilder). Display names containing "Power Virtual Agents" or "Copilot Studio"
    are also matched. An app registration is marked when its service principal is, so
    use -Type All (the default) for the most complete detection.

.PARAMETER CredentialWarningDays
    Credentials expiring within this many days are flagged 'Expiring soon'. Default 30.

.PARAMETER IncludeRecentUsers
    Also list the most recent users to sign in to each app (interactive or non-interactive),
    from the sign-in logs. Off by default: sign-in log queries are slow, so this adds time
    on tenants with many active apps.

    To keep it as quick as possible, only apps the sign-in activity report shows had user
    sign-ins in the period are queried, the queries are sent 20 at a time with Graph $batch,
    and each app's search starts with the day before its last user sign-in, widening to 7
    days and then the whole period only when that didn't find enough users.

.PARAMETER RecentUserCount
    With -IncludeRecentUsers: how many of the most recent distinct users to list per app. Default 5.

.PARAMETER RecentSignInDays
    With -IncludeRecentUsers: how far back to look in the sign-in logs (max 30, the log
    retention on P1/P2). Default 30.

.PARAMETER SkipRecentUsers
    Obsolete: recent users are now off unless -IncludeRecentUsers is used. Kept so existing
    commands still run.

.PARAMETER SkipPermissions
    Don't read API permissions, assess privilege or work out each app's purpose.

.PARAMETER SkipProvisioning
    Don't check for SCIM provisioning jobs (one call per enterprise app that can have one;
    needs Synchronization.Read.All - without it provisioning shows as 'Not checked').

.PARAMETER OutputPath
    Optional path to export the results to CSV.

.EXAMPLE
    .\Get-EntraAppSignInReport.ps1 -TenantId contoso.onmicrosoft.com -OutputPath .\apps.csv

.EXAMPLE
    # Apps not signed in to for 90+ days (or never)
    .\Get-EntraAppSignInReport.ps1 |
        Where-Object { $null -eq $_.LastSignIn -or $_.DaysSinceLastSignIn -ge 90 } |
        Format-Table ObjectType, DisplayName, LastSignIn, Owners

.EXAMPLE
    # Leave out Copilot Studio / Power Virtual Agents apps
    .\Get-EntraAppSignInReport.ps1 -ExcludeCopilotStudio -OutputPath .\apps.csv

.EXAMPLE
    # App-only connection with a certificate
    Connect-MgGraph -TenantId <tenant> -ClientId <appId> -CertificateThumbprint <thumb>
    .\Get-EntraAppSignInReport.ps1 -OutputPath .\apps.csv
#>
[CmdletBinding()]
param(
    [string]$TenantId,

    [ValidateSet('All', 'AppRegistrations', 'EnterpriseApps')]
    [string]$Type = 'All',

    [switch]$IncludeMicrosoftApps,

    [switch]$IncludeManagedIdentities,

    [switch]$ExcludeCopilotStudio,

    [ValidateRange(1, 365)][int]$CredentialWarningDays = 30,

    [switch]$IncludeRecentUsers,
    [ValidateRange(1, 50)][int]$RecentUserCount = 5,

    [ValidateRange(1, 30)][int]$RecentSignInDays = 30,

    [switch]$SkipRecentUsers,

    [switch]$SkipPermissions,

    [switch]$SkipProvisioning,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Tenant that owns Microsoft first-party applications
$MicrosoftTenantIds = @(
    'f8cdef31-a31e-4b4a-93e4-5f571e91255a', # Microsoft Services
    '72f988bf-86f1-41af-91ab-2d7cd011db47'  # Microsoft corporate
)

# Microsoft apps to mark (and not to treat as deletion candidates):
#  * service principals published from a Microsoft tenant
#  * known Microsoft first-party app IDs (MicrosoftFirstPartyApps.csv, next to this script) and
#    older first-party services with well-known app IDs (00000005-0000-0000-c000-000000000000 =
#    Workflow, 00000002-0000-0ff1-ce00-000000000000 = Exchange Online, ...), which can carry
#    another owner tenant or none. App IDs are unique across Entra ID, so these can't be spoofed.
#  * apps that Microsoft services create in your own tenant: apps owned by a Microsoft service
#    principal (e.g. "Workflow", owned by Office 365 SharePoint Online), and well-known ones by
#    display name (only for apps owned by your tenant, so another tenant's app can't claim to
#    be one by its name)
$MicrosoftPublisherTenantIds = @($MicrosoftTenantIds) + @(
    '47df5bb7-e6bc-4256-afb0-dd8c8e3c1ce8', # Microsoft (first-party apps)
    'cdc5aeea-15c5-4db6-b079-fcadd2505dc2'  # Microsoft (first-party apps)
)
$MicrosoftLegacyAppIdPattern = '^0{7}[0-9a-f]-0000-(0000-c000|0ff1-ce00)-0{12}$'
$MicrosoftKnownApps = @{}
$knownAppsPath = Join-Path $PSScriptRoot 'MicrosoftFirstPartyApps.csv'
if (Test-Path $knownAppsPath) {
    foreach ($row in Import-Csv $knownAppsPath) { if ($row.AppId) { $MicrosoftKnownApps[$row.AppId.ToLowerInvariant()] = $row.DisplayName } }
}
$MicrosoftServiceApps = @(
    @{ Pattern = '^SharePoint Online (Client Extensibility Web Application Principal( Helper)?|Web Client Extensibility( Isolated)?)$'
       Reason = 'Created by SharePoint Online for SharePoint Framework (SPFx) solutions that call APIs. Deleting it breaks them: manage its permissions on the API access page of the SharePoint admin center instead.' }
    @{ Pattern = '^P2P Server$'
       Reason = 'Created by Entra ID for peer-to-peer device authentication (e.g. Remote Desktop to Entra-joined devices). Deleting it breaks that.' }
    @{ Pattern = '^(b2c-extensions-app|aad-extensions-app)\b'
       Reason = 'Created by Azure AD B2C / External ID to store custom user attributes. Deleting it loses that data.' }
    @{ Pattern = '^Tenant Schema Extension App$'
       Reason = 'Created by Microsoft Entra Connect to hold synced directory extension attributes. Deleting it loses that data.' }
    @{ Pattern = '^ConnectSyncProvisioning_'
       Reason = 'Created by Microsoft Entra Connect / cloud sync so the sync service can authenticate. Deleting it stops synchronisation.' }
    @{ Pattern = '^ExchangeServerApp-'
       Reason = 'Created by the Exchange hybrid configuration (dedicated hybrid application). Deleting it breaks hybrid features such as free/busy.' }
    @{ Pattern = '^(Proxy)?IdentityExperienceFramework$'
       Reason = 'Required by Azure AD B2C custom policies. Deleting it breaks sign-in through those policies.' }
    @{ Pattern = '^\[Storage Account\] '
       Reason = 'Created by Azure Files when Microsoft Entra Kerberos authentication is turned on for the storage account. Deleting it breaks identity-based access to the file shares.' }
)

# Signals that an app was created by Copilot Studio / Power Virtual Agents
$CopilotStudioTagPatterns = @(
    '^AgentCreatedBy:CopilotStudio$',
    '^power-virtual-agents-',
    '^AIAgentBuilder$'
)
$CopilotStudioNamePatterns = @('Power Virtual Agents', 'Copilot Studio')

#region Helpers ---------------------------------------------------------------

function Get-MicrosoftAppInfo {
    <#
        Is this a Microsoft app that shouldn't be deleted? Returns @{ Kind; Reason } or $null.
        Kind: 'First-party' (published by Microsoft) or 'Microsoft service' (created in your
        tenant by a Microsoft service).
    #>
    param($Object, [string]$ObjectType, [object[]]$Owners = @())
    $appId = [string](Get-Prop $Object 'appId')
    $name = [string](Get-Prop $Object 'displayName')
    $owner = ''
    if ($ObjectType -eq 'EnterpriseApp') {
        $owner = [string](Get-Prop $Object 'appOwnerOrganizationId')
        if ($owner -in $MicrosoftPublisherTenantIds) {
            return @{ Kind = 'First-party'; Reason = "Microsoft first-party app (published by Microsoft tenant $owner). Microsoft manages it: don't delete or disable it, or change its permissions." }
        }
    }
    $known = if ($appId) { $MicrosoftKnownApps[$appId.ToLowerInvariant()] } else { $null }
    if ($known) {
        return @{ Kind = 'First-party'; Reason = "Microsoft first-party app ($known). Microsoft manages it: don't delete or disable it, or change its permissions." }
    }
    if ($appId -match $MicrosoftLegacyAppIdPattern) {
        return @{ Kind = 'First-party'; Reason = 'Microsoft first-party service with a well-known app ID (e.g. Office 365 Workflow, Exchange Online, SharePoint Online). Microsoft manages it: don''t delete or disable it.' }
    }
    $msOwner = Get-MicrosoftOwnerName -Owners $Owners
    if ($msOwner) {
        return @{ Kind = 'Microsoft service'; Reason = "Owned by $msOwner, a Microsoft service that created and manages it. Deleting or disabling it can break that service: leave it in place." }
    }
    # Name rules only for apps that belong to this tenant
    if ($ObjectType -eq 'EnterpriseApp' -and $owner -ne [string]$script:HomeTenantId) { return $null }
    foreach ($m in $MicrosoftServiceApps) {
        if ($name -match $m.Pattern) { return @{ Kind = 'Microsoft service'; Reason = $m.Reason } }
    }
    return $null
}

function Test-MicrosoftServicePrincipal {
    <# Is this (appId, publisher tenant) a Microsoft first-party service principal? #>
    param([string]$AppId, [string]$OwnerTenantId)
    return ($OwnerTenantId -and $OwnerTenantId -in $MicrosoftPublisherTenantIds) -or
        ($AppId -and ($MicrosoftKnownApps.ContainsKey($AppId.ToLowerInvariant()) -or $AppId -match $MicrosoftLegacyAppIdPattern))
}

function Get-MicrosoftOwnerName {
    <# Name of the first owner that is a Microsoft first-party service principal, or $null. #>
    param([object[]]$Owners)
    foreach ($o in @($Owners | Where-Object { $_ })) {
        if ((Get-Prop $o '@odata.type') -ne '#microsoft.graph.servicePrincipal') { continue }
        $info = $script:OwnerSpInfo[[string](Get-Prop $o 'id')]
        if ($info -and (Test-MicrosoftServicePrincipal -AppId $info.AppId -OwnerTenantId $info.OwnerTenantId)) {
            return $(if ($info.Name) { $info.Name } else { 'a Microsoft service principal' })
        }
    }
    return $null
}

function Get-CopilotStudioSignal {
    <# Returns what identifies the object as a Copilot Studio / PVA app, or $null. #>
    param($Object)
    foreach ($tag in @(Get-Prop $Object 'tags' | Where-Object { $_ })) {
        foreach ($pattern in $CopilotStudioTagPatterns) {
            if ($tag -match $pattern) { return "Tag: $tag" }
        }
    }
    $name = [string](Get-Prop $Object 'displayName')
    foreach ($pattern in $CopilotStudioNamePatterns) {
        if ($name -like "*$pattern*") { return "Name contains '$pattern'" }
    }
    return $null
}

function Invoke-GraphPaged {
    <# Follows @odata.nextLink and emits every item in 'value'. #>
    param(
        [Parameter(Mandatory)][string]$Uri,
        [hashtable]$Headers = @{}
    )
    $next = $Uri
    while ($next) {
        $response = Invoke-MgGraphRequest -Method GET -Uri $next -Headers $Headers -OutputType Hashtable
        if ($response.ContainsKey('value')) {
            foreach ($item in $response['value']) { $item }
        }
        $next = if ($response.ContainsKey('@odata.nextLink')) { $response['@odata.nextLink'] } else { $null }
    }
}

function Get-Prop {
    <# Safe hashtable lookup (StrictMode friendly). #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $null
    }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function ConvertTo-UtcDate {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    try {
        return [datetime]::Parse(
            [string]$Value,
            [System.Globalization.CultureInfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor
            [System.Globalization.DateTimeStyles]::AssumeUniversal)
    }
    catch { return $null }
}

function Format-Owner {
    <# Returns a friendly label for an owner directory object (user or service principal). #>
    param($Owner)
    $odataType = Get-Prop $Owner '@odata.type'
    $name      = Get-Prop $Owner 'displayName'
    switch ($odataType) {
        '#microsoft.graph.user' {
            $upn = Get-Prop $Owner 'userPrincipalName'
            $label = if ($upn) { "$name <$upn>" } else { "$name" }
        }
        '#microsoft.graph.servicePrincipal' { $label = "$name (service principal)" }
        default { $label = if ($name) { "$name" } else { [string](Get-Prop $Owner 'id') } }
    }
    $id = [string](Get-Prop $Owner 'id')
    if ($script:OwnerEnabled -and $script:OwnerEnabled.ContainsKey($id) -and -not $script:OwnerEnabled[$id]) {
        $label += ' [disabled]'
    }
    return $label
}

function Get-Owners {
    <#
        Returns owners for an object. Uses the expanded owners where possible, but
        $expand is capped at 20 items, so fetch the full list when we hit that cap.
    #>
    param($Object, [ValidateSet('applications', 'servicePrincipals')][string]$Collection)
    $owners = @(Get-Prop $Object 'owners' | Where-Object { $_ })
    if ($owners.Count -ge 20) {
        $owners = @(Invoke-GraphPaged -Uri "https://graph.microsoft.com/v1.0/$Collection/$($Object['id'])/owners?`$top=999")
    }
    return , $owners
}

function Get-SignInSummary {
    <# Works out the most recent sign-in across all methods for an appId. #>
    param([string]$AppId)

    $result = [ordered]@{
        LastSignIn                    = $null
        LastSignInType                = $null
        LastDelegatedClientSignIn     = $null
        LastDelegatedResourceSignIn   = $null
        LastAppOnlyClientSignIn       = $null
        LastAppOnlyResourceSignIn     = $null
    }
    if (-not $script:SignInLookup -or -not $AppId -or -not $script:SignInLookup.ContainsKey($AppId)) {
        return $result
    }
    $activity = $script:SignInLookup[$AppId]

    $map = [ordered]@{
        LastDelegatedClientSignIn   = @{ Prop = 'delegatedClientSignInActivity';                  Label = 'Delegated (client)' }
        LastDelegatedResourceSignIn = @{ Prop = 'delegatedResourceSignInActivity';                Label = 'Delegated (resource)' }
        LastAppOnlyClientSignIn     = @{ Prop = 'applicationAuthenticationClientSignInActivity';  Label = 'App-only (client)' }
        LastAppOnlyResourceSignIn   = @{ Prop = 'applicationAuthenticationResourceSignInActivity'; Label = 'App-only (resource)' }
    }

    foreach ($key in $map.Keys) {
        $date = ConvertTo-UtcDate (Get-Prop (Get-Prop $activity $map[$key].Prop) 'lastSignInDateTime')
        $result[$key] = $date
        if ($date -and (-not $result.LastSignIn -or $date -gt $result.LastSignIn)) {
            $result.LastSignIn     = $date
            $result.LastSignInType = $map[$key].Label
        }
    }

    # Overall value reported by Graph (covers anything not broken out above)
    $overall = ConvertTo-UtcDate (Get-Prop (Get-Prop $activity 'lastSignInActivity') 'lastSignInDateTime')
    if ($overall -and (-not $result.LastSignIn -or $overall -gt $result.LastSignIn)) {
        $result.LastSignIn     = $overall
        $result.LastSignInType = 'Any'
    }
    return $result
}

#endregion

function Get-CredentialSummary {
    <# Client secrets (passwordCredentials) and certificates (keyCredentials) on an app or service principal. #>
    param($Object)
    $now = [datetime]::UtcNow
    $creds = @(
        @(Get-Prop $Object 'passwordCredentials') | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Kind = 'Secret'; Name = [string](Get-Prop $_ 'displayName'); KeyId = [string](Get-Prop $_ 'keyId'); End = (ConvertTo-UtcDate (Get-Prop $_ 'endDateTime')) } }
        @(Get-Prop $Object 'keyCredentials') | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Kind = 'Certificate'; Name = [string](Get-Prop $_ 'displayName'); KeyId = [string](Get-Prop $_ 'keyId'); End = (ConvertTo-UtcDate (Get-Prop $_ 'endDateTime')) } }
    )
    $valid = @($creds | Where-Object { -not $_.End -or $_.End -gt $now } | Sort-Object End)
    $expired = @($creds | Where-Object { $_.End -and $_.End -le $now })
    $next = $valid | Where-Object { $_.End } | Select-Object -First 1
    $status = if (-not $creds.Count) { 'No credentials' }
        elseif (-not $valid.Count) { 'All expired' }
        elseif ($next -and $next.End -le $now.AddDays($CredentialWarningDays)) { 'Expiring soon' }
        else { 'OK' }
    $describe = { param($c)
        $label = if ($c.Name) { "'$($c.Name)'" } else { "(no name, $($c.KeyId.Substring(0, [math]::Min(8, $c.KeyId.Length))))" }
        $when = if ($c.End) { $c.End.ToString('yyyy-MM-dd') } else { 'no expiry' }
        "$($c.Kind) $label expires $when$(if ($c.End -and $c.End -le $now) { ' [expired]' })"
    }
    return [ordered]@{
        CredentialCount        = $creds.Count
        SecretCount            = @($creds | Where-Object Kind -eq 'Secret').Count
        CertificateCount       = @($creds | Where-Object Kind -eq 'Certificate').Count
        ExpiredCredentialCount = $expired.Count
        NextCredentialExpiry   = $(if ($next) { $next.End } else { $null })
        CredentialStatus       = $status
        Credentials            = (@($creds | Sort-Object End | ForEach-Object { & $describe $_ }) -join '; ')
    }
}

function Invoke-GraphGetBatch {
    <#
        Sends GET requests through Graph $batch, 20 per call (Graph runs them in parallel), and
        retries throttled ones. Requests: @{ Id; Url } with Url relative to the version root.
        Returns id -> @{ Status; Body }.
    #>
    param([object[]]$Requests, [string]$Version = 'beta')
    $out = @{}
    for ($i = 0; $i -lt $Requests.Count; $i += 20) {
        $pending = @($Requests[$i..([math]::Min($i + 19, $Requests.Count - 1))])
        for ($attempt = 1; $pending.Count -and $attempt -le 6; $attempt++) {
            $body = @{ requests = @($pending | ForEach-Object { @{ id = $_.Id; method = 'GET'; url = $_.Url } }) } | ConvertTo-Json -Depth 4
            try {
                $resp = Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/$Version/`$batch" -Body $body -ContentType 'application/json' -OutputType Hashtable
            } catch {
                foreach ($q in $pending) { $out[$q.Id] = @{ Status = 0; Body = @{ error = @{ message = $_.Exception.Message } } } }
                $pending = @(); break
            }
            $retry = @(); $wait = 0
            foreach ($r in @($resp['responses'])) {
                if ($null -eq $r) { continue }
                $id = [string]$r['id']; $code = [int]$r['status']
                if ($code -eq 429 -or $code -ge 500) {
                    $retry += @($pending | Where-Object { $_.Id -eq $id })
                    $ra = Get-Prop (Get-Prop $r 'headers') 'Retry-After'
                    $wait = [math]::Max($wait, $(if ($ra) { [int]$ra } else { 5 * $attempt }))
                }
                else { $out[$id] = @{ Status = $code; Body = $r['body'] } }
            }
            $pending = $retry
            if ($pending.Count) { Start-Sleep -Seconds ([math]::Min(60, $wait)) }
        }
        foreach ($q in $pending) { $out[$q.Id] = @{ Status = 429; Body = $null } }
    }
    return $out
}

function Get-RecentUsersForApps {
    <#
        The most recent distinct users who signed in successfully to each app (as the client, or
        to it as a resource), interactive or non-interactive, from the sign-in logs.
        Apps: list of @{ AppId; Fields = @(@{ Field = 'appId'|'resourceId'; Last = [datetime] }) },
        fields in the order to try. Returns appId -> @{ Users = @(...); Note = '...' }.

        Sign-in log queries are slow mostly in proportion to the time range scanned, so each app's
        search starts with the day before its last user sign-in (from the sign-in activity report)
        and only widens (7 days, then the whole period) if that didn't find enough users. Every
        round of queries goes out together through $batch.
    #>
    param([object[]]$Apps)
    $now = [datetime]::UtcNow
    $periodStart = $now.AddDays(-$RecentSignInDays)
    $windows = @(@(1, 7, $RecentSignInDays) | Where-Object { $_ -le $RecentSignInDays } | Sort-Object -Unique)
    $select = 'createdDateTime,userId,userPrincipalName,userDisplayName,signInEventTypes,isInteractive,status,authenticationRequirement'
    $iso = { param($d) $d.ToString('yyyy-MM-ddTHH:mm:ssZ') }

    # Points a state at the next time window for its current field, or the next field; $false when finished
    $advance = {
        param($st)
        while ($true) {
            if ($null -ne $st.Field) {
                $st.Stage++
                if ($st.Stage -lt $windows.Count) {
                    $to = if ($st.Stage -eq 0) { $now } else { $st.Last.AddDays(-$windows[$st.Stage - 1]) }
                    $from = $st.Last.AddDays(-$windows[$st.Stage]); if ($from -lt $periodStart) { $from = $periodStart }
                    if ($to -le $from) { continue }
                    $f = "$($st.Field) eq '$($st.AppId)' and createdDateTime ge $(& $iso $from) and createdDateTime lt $(& $iso $to) and signInEventTypes/any(t: t eq 'interactiveUser' or t eq 'nonInteractiveUser')"
                    $st.Url = "/auditLogs/signIns?`$filter=$([uri]::EscapeDataString($f))&`$select=$select&`$top=999"
                    $st.Pages = 0
                    return $true
                }
                if ($st.Users.Count) { return $false }   # field searched; only try the next field if it found nobody
            }
            if (-not $st.Queue.Count) { return $false }
            $next, $rest = $st.Queue; $st.Queue = @($rest | Where-Object { $_ })
            $st.Field = $next.Field; $st.Last = $(if ($next.Last -and $next.Last -lt $now) { $next.Last } else { $now }); $st.Stage = -1
        }
    }

    $states = foreach ($a in $Apps) {
        $st = [pscustomobject]@{ AppId = $a.AppId; Queue = @($a.Fields); Field = $null; Last = $null; Stage = -1; Url = $null; Pages = 0
            Users = [ordered]@{}; Note = ''; Done = $false }
        if (-not (& $advance $st)) { $st.Done = $true }
        $st
    }
    $states = @($states)
    $round = 0
    while ($true) {
        $active = @($states | Where-Object { -not $_.Done })
        if (-not $active.Count) { break }
        $round++
        Write-Progress -Activity 'Recent user sign-ins' -Status "Round $round : $($active.Count) app(s) still searching" -PercentComplete ((($states.Count - $active.Count) / [math]::Max(1, $states.Count)) * 100)
        $byId = @{}; $reqs = for ($k = 0; $k -lt $active.Count; $k++) { $byId["q$k"] = $active[$k]; @{ Id = "q$k"; Url = $active[$k].Url } }
        $results = Invoke-GraphGetBatch -Requests @($reqs)
        foreach ($id in $byId.Keys) {
            $st = $byId[$id]; $res = $results[$id]
            if (-not $res -or $res.Status -ne 200) {
                $msg = Get-Prop (Get-Prop (Get-Prop $res 'Body') 'error') 'message'
                $st.Note = "sign-in logs unavailable (HTTP $(if ($res) { $res.Status } else { '?' })$(if ($msg) { ": $msg" }))"
                $st.Done = $true; continue
            }
            foreach ($e in @(Get-Prop $res.Body 'value')) {
                if ($null -eq $e) { continue }
                if ([int](Get-Prop (Get-Prop $e 'status') 'errorCode') -ne 0) { continue }   # successful sign-ins only
                $uid = [string](Get-Prop $e 'userId'); if (-not $uid -or $st.Users.Contains($uid)) { continue }
                $types = @(Get-Prop $e 'signInEventTypes')
                $st.Users[$uid] = [pscustomobject]@{
                    Name = [string](Get-Prop $e 'userDisplayName'); Upn = [string](Get-Prop $e 'userPrincipalName')
                    When = ConvertTo-UtcDate (Get-Prop $e 'createdDateTime')
                    Type = $(if ($types -contains 'interactiveUser' -or (Get-Prop $e 'isInteractive')) { 'interactive' } else { 'non-interactive' })
                    Auth = $(if ((Get-Prop $e 'authenticationRequirement') -eq 'multiFactorAuthentication') { 'MFA' } else { 'single-factor' })
                }
                if ($st.Users.Count -ge $RecentUserCount) { break }
            }
            if ($st.Users.Count -ge $RecentUserCount) { $st.Done = $true; continue }
            $nextLink = [string](Get-Prop $res.Body '@odata.nextLink')
            if ($nextLink -and $st.Pages -lt 2) { $st.Pages++; $st.Url = $nextLink -replace '^https://graph\.microsoft\.com/(beta|v1\.0)', '' ; continue }
            if (-not (& $advance $st)) { $st.Done = $true }
        }
    }
    Write-Progress -Activity 'Recent user sign-ins' -Completed
    $out = @{}
    foreach ($st in $states) {
        # Windows are searched newest first, but sort anyway in case of overlap at the edges
        $out[$st.AppId] = @{ Users = @($st.Users.Values | Sort-Object When -Descending); Note = $st.Note }
    }
    return $out
}


# --- Permission risk -------------------------------------------------------------------
# Application permissions act as the app itself across the whole tenant, so they're rated
# on what they allow. Delegated permissions are limited to what the signed-in user can do,
# so they rate lower (higher with admin consent, which applies them to every user).
$PermissionRisk = @{
    Critical = @(
        # Can grant themselves (or anything) more access, take over identities or devices
        'RoleManagement.ReadWrite.Directory', 'AppRoleAssignment.ReadWrite.All', 'Application.ReadWrite.All', 'Directory.ReadWrite.All',
        'DelegatedPermissionGrant.ReadWrite.All', 'Policy.ReadWrite.PermissionGrant', 'RoleAssignmentSchedule.ReadWrite.Directory',
        'RoleEligibilitySchedule.ReadWrite.Directory', 'RoleManagementPolicy.ReadWrite.Directory', 'PrivilegedAccess.ReadWrite.AzureADGroup',
        'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup', 'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup',
        'UserAuthenticationMethod.ReadWrite.All', 'Policy.ReadWrite.AuthenticationMethod', 'Domain.ReadWrite.All', 'Organization.ReadWrite.All',
        'DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementRBAC.ReadWrite.All', 'DeviceManagementScripts.ReadWrite.All',
        'Sites.FullControl.All', 'full_access_as_app', 'EWS.AccessAsApp'
    )
    High = @(
        # Read or change everyone's data, or security-relevant settings
        'Mail.ReadWrite', 'Mail.Send', 'Mail.Read', 'MailboxSettings.ReadWrite', 'Calendars.ReadWrite', 'Contacts.ReadWrite',
        'Files.ReadWrite.All', 'Files.Read.All', 'Sites.ReadWrite.All', 'Sites.Read.All', 'Sites.Manage.All', 'Notes.ReadWrite.All',
        'Chat.Read.All', 'Chat.ReadWrite.All', 'ChannelMessage.Read.All', 'OnlineMeetingTranscript.Read.All', 'OnlineMeetingRecording.Read.All',
        'User.ReadWrite.All', 'User.ManageIdentities.All', 'User-PasswordProfile.ReadWrite.All', 'User.EnableDisableAccount.All', 'User.DeleteRestore.All',
        'Group.ReadWrite.All', 'GroupMember.ReadWrite.All', 'Policy.ReadWrite.ConditionalAccess', 'Policy.ReadWrite.TrustFramework',
        'IdentityRiskyUser.ReadWrite.All', 'Device.ReadWrite.All', 'BitlockerKey.Read.All', 'DeviceLocalCredential.Read.All',
        'DeviceManagementManagedDevices.PrivilegedOperations.All', 'DeviceManagementManagedDevices.ReadWrite.All', 'DeviceManagementApps.ReadWrite.All',
        'Exchange.ManageAsApp', 'Exchange.ManageAsAppV2', 'SecurityEvents.ReadWrite.All', 'ThreatIndicators.ReadWrite.OwnedBy', 'TeamMember.ReadWrite.All',
        'Directory.AccessAsUser.All', 'EntitlementManagement.ReadWrite.All', 'Synchronization.ReadWrite.All'
    )
    Medium = @(
        # Read the directory or audit data, or narrower writes
        'Directory.Read.All', 'User.Read.All', 'Group.Read.All', 'GroupMember.Read.All', 'AuditLog.Read.All', 'Policy.Read.All', 'Application.Read.All',
        'RoleManagement.Read.Directory', 'RoleManagement.Read.All', 'Application.ReadWrite.OwnedBy', 'Mail.ReadBasic.All', 'Calendars.Read', 'Contacts.Read',
        'MailboxSettings.Read', 'Device.Read.All', 'DeviceManagementManagedDevices.Read.All', 'SecurityEvents.Read.All', 'IdentityRiskyUser.Read.All',
        'Reports.Read.All', 'Team.ReadBasic.All', 'Channel.ReadBasic.All', 'TeamSettings.ReadWrite.All', 'Sites.Selected', 'user_impersonation'
    )
}
$PermissionLevel = @{}
foreach ($lvl in 'Medium', 'High', 'Critical') { foreach ($n in $PermissionRisk[$lvl]) { $PermissionLevel[$n.TrimEnd('?').ToLowerInvariant()] = $lvl } }
$SignInScopes = @('openid', 'profile', 'email', 'offline_access', 'user.read')

function Get-PermissionRisk {
    <# Risk of one permission: Critical, High, Medium, Low or None. #>
    param([string]$Resource, [string]$ResourceAppId, [string]$Permission, [ValidateSet('Application', 'Delegated')][string]$Kind, [switch]$AdminConsent)
    $p = $Permission.ToLowerInvariant()
    if ($Kind -eq 'Delegated' -and $p -in $SignInScopes) { return @{ Level = 'None' } }
    $level = if ($PermissionLevel.ContainsKey($p)) { $PermissionLevel[$p] }
        elseif ($p -match 'fullcontrol|full_access') { 'Critical' }
        elseif ($p -match 'readwrite\.all$|write\.all$|\.manage|readwrite\.directory|manageasapp') { 'High' }
        elseif ($p -match 'readwrite|write|send|create|delete') { 'Medium' }
        elseif ($p -match '\.all$|read\.all') { 'Medium' }
        else { 'Low' }
    if ($Kind -eq 'Delegated') {
        # Acts as the signed-in user: one step lower, and one more step without admin consent
        $map = @{ Critical = 'High'; High = 'Medium'; Medium = 'Low'; Low = 'Low' }
        $level = $map[$level]
        if ($p -eq 'directory.accessasuser.all') { $level = 'High' }
        if (-not $AdminConsent -and $level -ne 'Low') { $level = $map[$level] }
    }
    return @{ Level = $level }
}

#region Connect ---------------------------------------------------------------

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    throw "Microsoft.Graph.Authentication module not found. Install it with: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser"
}
Import-Module Microsoft.Graph.Authentication

$requiredScopes = @('Application.Read.All', 'Directory.Read.All', 'AuditLog.Read.All')
$context = Get-MgContext
$needConnect = -not $context -or ($TenantId -and $context.TenantId -ne $TenantId)
if (-not $needConnect -and $context.PSObject.Properties['AuthType'] -and "$($context.AuthType)" -eq 'Delegated') {
    # An existing session (e.g. from another report) may not have the scopes this one needs
    $have = @($context.Scopes | Where-Object { $_ })
    $missing = @($requiredScopes | Where-Object { $_ -notin $have -and ($_ -replace '\.Read\.', '.ReadWrite.') -notin $have })
    if ($missing.Count) {
        Write-Host "Current Graph session is missing $($missing -join ', '); reconnecting." -ForegroundColor Yellow
        $needConnect = $true
    }
}
if ($needConnect) {
    # Synchronization.Read.All is optional (SCIM provisioning shows as "Not checked" without it)
    $scopes = @($requiredScopes) + @(if (-not $SkipPermissions -and -not $SkipProvisioning) { 'Synchronization.Read.All' })
    $connectParams = @{ Scopes = $scopes; NoWelcome = $true }
    if ($TenantId) { $connectParams.TenantId = $TenantId }
    Connect-MgGraph @connectParams
    $context = Get-MgContext
}
Write-Verbose "Connected to tenant $($context.TenantId) as $($context.Account)$($context.AppName)"
$script:HomeTenantId = [string]$context.TenantId

#endregion

#region Sign-in activity ------------------------------------------------------

Write-Host 'Retrieving service principal sign-in activity...' -ForegroundColor Cyan
$script:SignInLookup = @{}
$signInDataAvailable = $true
try {
    foreach ($a in Invoke-GraphPaged -Uri 'https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities') {
        $appId = Get-Prop $a 'appId'
        if ($appId) { $script:SignInLookup[$appId] = $a }
    }
    Write-Host "  $($script:SignInLookup.Count) sign-in activity records found."
}
catch {
    $signInDataAvailable = $false
    Write-Warning ("Could not read sign-in activity (requires AuditLog.Read.All, a reports reader role " +
                   "and an Entra ID P1/P2 licence). Sign-in columns will be empty. Error: $($_.Exception.Message)")
}

#endregion

$pending = [System.Collections.Generic.List[object]]::new()
$results = [System.Collections.Generic.List[object]]::new()
$now = [datetime]::UtcNow
$script:OwnerEnabled = @{}
$script:OwnerSpInfo = @{}   # owner service principal id -> @{ AppId; OwnerTenantId; Name }

function Resolve-OwnerAccountStatus {
    <#
        Looks up accountEnabled for every distinct owner (users and service principals)
        using Graph JSON batching (20 requests per batch). Results go in $script:OwnerEnabled.
    #>
    param([object[]]$OwnerObjects)

    $todo = @{}
    foreach ($o in $OwnerObjects) {
        $id = [string](Get-Prop $o 'id')
        if (-not $id -or $todo.ContainsKey($id)) { continue }
        $isSp = (Get-Prop $o '@odata.type') -eq '#microsoft.graph.servicePrincipal'
        if ($isSp -and -not $script:OwnerSpInfo.ContainsKey($id) -and (Get-Prop $o 'appId')) {
            $script:OwnerSpInfo[$id] = @{ AppId = [string](Get-Prop $o 'appId'); OwnerTenantId = [string](Get-Prop $o 'appOwnerOrganizationId'); Name = [string](Get-Prop $o 'displayName') }
        }
        $enabled = Get-Prop $o 'accountEnabled'
        if ($null -ne $enabled) { $script:OwnerEnabled[$id] = [bool]$enabled }
        # Look it up if its status is unknown, or (service principals) we don't know which app it is
        if ($script:OwnerEnabled.ContainsKey($id) -and (-not $isSp -or $script:OwnerSpInfo.ContainsKey($id))) { continue }
        $collection = switch (Get-Prop $o '@odata.type') {
            '#microsoft.graph.user'             { 'users' }
            '#microsoft.graph.servicePrincipal' { 'servicePrincipals' }
            default                             { $null }
        }
        if ($collection) { $todo[$id] = $collection }
    }
    if ($todo.Count -eq 0) { return }

    Write-Host "Checking account status of $($todo.Count) owner(s)..." -ForegroundColor Cyan
    $ids = @($todo.Keys)
    for ($i = 0; $i -lt $ids.Count; $i += 20) {
        $chunk = $ids[$i..([math]::Min($i + 19, $ids.Count - 1))]
        $attempt = 0
        while ($chunk.Count -gt 0 -and $attempt -lt 5) {
            $attempt++
            $requests = @(foreach ($id in $chunk) {
                $sel = if ($todo[$id] -eq 'servicePrincipals') { 'id,accountEnabled,appId,appOwnerOrganizationId,displayName' } else { 'id,accountEnabled' }
                @{ id = $id; method = 'GET'; url = "/$($todo[$id])/$($id)?`$select=$sel" }
            })
            $body = @{ requests = $requests } | ConvertTo-Json -Depth 5
            $resp = Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/$batch' `
                        -Body $body -ContentType 'application/json' -OutputType Hashtable
            $retry = @()
            $wait = 0
            foreach ($r in $resp['responses']) {
                $status = [int]$r['status']
                if ($status -eq 200) {
                    $b = $r['body']
                    $script:OwnerEnabled[[string]$r['id']] = [bool](Get-Prop $b 'accountEnabled')
                    if (Get-Prop $b 'appId') {
                        $script:OwnerSpInfo[[string]$r['id']] = @{ AppId = [string](Get-Prop $b 'appId'); OwnerTenantId = [string](Get-Prop $b 'appOwnerOrganizationId'); Name = [string](Get-Prop $b 'displayName') }
                    }
                }
                elseif ($status -eq 429 -or $status -ge 500) {
                    $retry += [string]$r['id']
                    $ra = Get-Prop (Get-Prop $r 'headers') 'Retry-After'
                    $wait = [math]::Max($wait, $(if ($ra) { [int]$ra } else { 5 }))
                }
                else {
                    Write-Verbose "Owner $($r['id']) status lookup returned HTTP $status"
                }
            }
            $chunk = $retry
            if ($chunk.Count -gt 0) { Start-Sleep -Seconds $wait }
        }
    }
}

function New-ResultRow {
    param(
        [string]$ObjectType, $Object, [string]$AppId, [object[]]$Owners, [System.Collections.IDictionary]$Extra
    )
    $signIn = Get-SignInSummary -AppId $AppId
    $disabledOwners = @($Owners | Where-Object { $script:OwnerEnabled[[string](Get-Prop $_ 'id')] -eq $false })
    $enabledOwners  = @($Owners | Where-Object { $script:OwnerEnabled[[string](Get-Prop $_ 'id')] -eq $true })
    $row = [ordered]@{
        ObjectType          = $ObjectType
        DisplayName         = Get-Prop $Object 'displayName'
        AppId               = $AppId
        ObjectId            = Get-Prop $Object 'id'
        CreatedDateTime     = ConvertTo-UtcDate (Get-Prop $Object 'createdDateTime')
        LastSignIn          = $signIn.LastSignIn
        LastSignInType      = $signIn.LastSignInType
        DaysSinceLastSignIn = if ($signIn.LastSignIn) { [int][math]::Floor(($now - $signIn.LastSignIn).TotalDays) } else { $null }
        OwnerCount          = $Owners.Count
        Owners              = ($Owners | ForEach-Object { Format-Owner $_ }) -join '; '
        EnabledOwnerCount   = $enabledOwners.Count
        DisabledOwnerCount  = $disabledOwners.Count
        DisabledOwners      = ($disabledOwners | ForEach-Object { Format-Owner $_ }) -join '; '
        AllOwnersDisabled   = ($Owners.Count -gt 0 -and $disabledOwners.Count -eq $Owners.Count)
    }
    foreach ($k in $Extra.Keys) { $row[$k] = $Extra[$k] }
    $row.LastDelegatedClientSignIn   = $signIn.LastDelegatedClientSignIn
    $row.LastDelegatedResourceSignIn = $signIn.LastDelegatedResourceSignIn
    $row.LastAppOnlyClientSignIn     = $signIn.LastAppOnlyClientSignIn
    $row.LastAppOnlyResourceSignIn   = $signIn.LastAppOnlyResourceSignIn
    $row.SignInDataAvailable         = $signInDataAvailable
    [pscustomobject]$row
}

$spSelect = 'id,appId,displayName,createdDateTime,servicePrincipalType,accountEnabled,appOwnerOrganizationId,signInAudience,tags,passwordCredentials,keyCredentials,preferredSingleSignOnMode,replyUrls'

#region App registrations -----------------------------------------------------

if ($Type -in 'All', 'AppRegistrations') {
    Write-Host 'Retrieving app registrations...' -ForegroundColor Cyan
    $select = 'id,appId,displayName,createdDateTime,signInAudience,publisherDomain,tags,passwordCredentials,keyCredentials,web,spa,publicClient,api,appRoles,requiredResourceAccess,isFallbackPublicClient'
    $uri = "https://graph.microsoft.com/v1.0/applications?`$select=$select&`$expand=owners&`$top=100"
    $count = 0
    foreach ($app in Invoke-GraphPaged -Uri $uri) {
        $count++
        Write-Progress -Activity 'App registrations' -Status "$count - $(Get-Prop $app 'displayName')"
        $owners = Get-Owners -Object $app -Collection 'applications'
        $pending.Add(@{ ObjectType = 'AppRegistration'; Object = $app; AppId = (Get-Prop $app 'appId'); Owners = $owners; Extra = ([ordered]@{
            ServicePrincipalType = $null
            AccountEnabled       = $null
            SignInAudience       = Get-Prop $app 'signInAudience'
            PublisherTenantId    = $context.TenantId
        }) })
    }
    Write-Progress -Activity 'App registrations' -Completed
    Write-Host "  $count app registrations found."
}

#endregion

#region Enterprise applications ----------------------------------------------

if ($Type -in 'All', 'EnterpriseApps') {
    Write-Host 'Retrieving enterprise applications (service principals)...' -ForegroundColor Cyan
    $uri = "https://graph.microsoft.com/v1.0/servicePrincipals?`$select=$spSelect&`$expand=owners&`$top=100"
    $count = 0
    $skipped = 0
    foreach ($sp in Invoke-GraphPaged -Uri $uri) {
        $spType   = Get-Prop $sp 'servicePrincipalType'
        $ownerOrg = [string](Get-Prop $sp 'appOwnerOrganizationId')

        if (-not $IncludeManagedIdentities -and $spType -eq 'ManagedIdentity') { $skipped++; continue }
        if (-not $IncludeMicrosoftApps -and $ownerOrg -in $MicrosoftTenantIds) { $skipped++; continue }

        $count++
        Write-Progress -Activity 'Enterprise applications' -Status "$count - $(Get-Prop $sp 'displayName')"
        $owners = Get-Owners -Object $sp -Collection 'servicePrincipals'
        $pending.Add(@{ ObjectType = 'EnterpriseApp'; Object = $sp; AppId = (Get-Prop $sp 'appId'); Owners = $owners; Extra = ([ordered]@{
            ServicePrincipalType = $spType
            AccountEnabled       = Get-Prop $sp 'accountEnabled'
            SignInAudience       = Get-Prop $sp 'signInAudience'
            PublisherTenantId    = $ownerOrg
        }) })
    }
    Write-Progress -Activity 'Enterprise applications' -Completed
    Write-Host "  $count enterprise applications found ($skipped excluded - use -IncludeMicrosoftApps / -IncludeManagedIdentities to include)."
}

#endregion

#region Owner account status and output ----------------------------------------

# Copilot Studio / PVA detection. Tags usually sit on the service principal, so an
# app registration inherits the flag from its service principal (and vice versa).
$copilotByAppId = @{}
foreach ($p in $pending) {
    $p.CopilotSignal = Get-CopilotStudioSignal $p.Object
    if ($p.CopilotSignal -and $p.AppId -and -not $copilotByAppId.ContainsKey($p.AppId)) {
        $copilotByAppId[$p.AppId] = "$($p.CopilotSignal) (on $(if ($p.ObjectType -eq 'EnterpriseApp') { 'enterprise app' } else { 'app registration' }))"
    }
}
$copilotCount = 0
$keep = [System.Collections.Generic.List[object]]::new()
foreach ($p in $pending) {
    $signal = if ($p.CopilotSignal) { $p.CopilotSignal } elseif ($p.AppId -and $copilotByAppId.ContainsKey($p.AppId)) { $copilotByAppId[$p.AppId] } else { $null }
    if ($signal) { $copilotCount++ }
    if ($signal -and $ExcludeCopilotStudio) { continue }
    $p.Extra.Tags                = (@(Get-Prop $p.Object 'tags' | Where-Object { $_ }) -join '; ')
    $p.Extra.IsCopilotStudio     = [bool]$signal
    $p.Extra.CopilotStudioSignal = $signal
    $keep.Add($p)
}
$pending = $keep

Resolve-OwnerAccountStatus -OwnerObjects @($pending | ForEach-Object { $_.Owners })

# Microsoft apps: an app registration and its enterprise app get the same marking
$msByAppId = @{}
foreach ($p in $pending) {
    $p.Ms = Get-MicrosoftAppInfo -Object $p.Object -ObjectType $p.ObjectType -Owners $p.Owners
    if ($p.Ms -and $p.AppId -and -not $msByAppId.ContainsKey($p.AppId)) { $msByAppId[$p.AppId] = $p.Ms }
}
foreach ($p in $pending) {
    $m = if ($p.Ms) { $p.Ms } elseif ($p.AppId -and $msByAppId.ContainsKey($p.AppId)) { $msByAppId[$p.AppId] } else { $null }
    $p.Extra.MicrosoftApp       = if ($m) { $m.Kind } else { '' }
    $p.Extra.MicrosoftAppReason = if ($m) { $m.Reason } else { '' }
}
$msCount = @($pending | Where-Object { $_.Extra.MicrosoftApp }).Count
if ($msCount) { Write-Host "  $msCount Microsoft app object(s) marked in MicrosoftApp (not to be deleted)." }

if ($copilotCount) {
    $verb = if ($ExcludeCopilotStudio) { 'excluded' } else { 'found (marked in IsCopilotStudio; use -ExcludeCopilotStudio to leave them out)' }
    Write-Host "  $copilotCount Copilot Studio / Power Virtual Agents object(s) $verb."
}


# Credentials (secrets / certificates) and their expiry
foreach ($p in $pending) {
    $cs = Get-CredentialSummary $p.Object
    foreach ($k in $cs.Keys) { $p.Extra[$k] = $cs[$k] }
}


# API permissions, privilege assessment and purpose ---------------------------------
# Worked out per appId, from both the app registration and the enterprise app (service
# principal) in this tenant, so both rows of the same app show the same values.
$permByAppId = @{}
if (-not $SkipPermissions) {
    Write-Host 'Reading API permissions...' -ForegroundColor Cyan
    $spByAppId = @{}; $appByAppId = @{}
    foreach ($p in $pending) {
        if (-not $p.AppId) { continue }
        if ($p.ObjectType -eq 'EnterpriseApp') { $spByAppId[$p.AppId] = $p.Object } else { $appByAppId[$p.AppId] = $p.Object }
    }
    # Service principals for app registrations whose enterprise app wasn't collected
    $missing = @($appByAppId.Keys | Where-Object { -not $spByAppId.ContainsKey($_) })
    if ($missing.Count) {
        $req = @(for ($i = 0; $i -lt $missing.Count; $i++) { @{ Id = "sp$i"; Url = "/servicePrincipals(appId='$($missing[$i])')?`$select=$spSelect" } })
        $resp = Invoke-GraphGetBatch -Requests $req -Version 'v1.0'
        for ($i = 0; $i -lt $missing.Count; $i++) { $r = $resp["sp$i"]; if ($r -and $r.Status -eq 200) { $spByAppId[$missing[$i]] = $r.Body } }
    }

    # Delegated permission grants (admin and user consent), for the whole tenant in one go
    $grantsByClient = @{}
    try {
        foreach ($g in Invoke-GraphPaged -Uri 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$top=999') {
            $c = [string](Get-Prop $g 'clientId')
            if (-not $grantsByClient.ContainsKey($c)) { $grantsByClient[$c] = [System.Collections.Generic.List[object]]::new() }
            $grantsByClient[$c].Add($g)
        }
    } catch { Write-Warning "Couldn't read delegated permission grants: $($_.Exception.Message)" }

    # Application permissions (app role assignments) per service principal
    $spIds = @($spByAppId.Values | ForEach-Object { [string](Get-Prop $_ 'id') } | Where-Object { $_ } | Sort-Object -Unique)
    $req = @(for ($i = 0; $i -lt $spIds.Count; $i++) { @{ Id = "ra$i"; Url = "/servicePrincipals/$($spIds[$i])/appRoleAssignments?`$top=999" } })
    $resp = Invoke-GraphGetBatch -Requests $req -Version 'v1.0'
    $rolesBySp = @{}
    $rolesFailed = @{}
    for ($i = 0; $i -lt $spIds.Count; $i++) {
        $r = $resp["ra$i"]
        if ($r -and $r.Status -eq 200) { $rolesBySp[$spIds[$i]] = @(Get-Prop $r.Body 'value' | Where-Object { $_ }) }
        else { $rolesBySp[$spIds[$i]] = @(); $rolesFailed[$spIds[$i]] = $true }
    }
    if ($rolesFailed.Count) { Write-Warning "Couldn't read application permissions for $($rolesFailed.Count) enterprise app(s); they're marked in PrivilegeFindings." }

    # The resource APIs (Microsoft Graph, Exchange, SharePoint, your own APIs...) to name permissions
    $resById = @{}; $resByAppId = @{}
    $addRes = { param($b)
        $info = @{ Name = [string](Get-Prop $b 'displayName'); AppId = [string](Get-Prop $b 'appId'); Roles = @{}; Scopes = @{} }
        foreach ($x in @(Get-Prop $b 'appRoles' | Where-Object { $_ })) { $info.Roles[[string](Get-Prop $x 'id')] = [string](Get-Prop $x 'value') }
        foreach ($x in @(Get-Prop $b 'oauth2PermissionScopes' | Where-Object { $_ })) { $info.Scopes[[string](Get-Prop $x 'id')] = [string](Get-Prop $x 'value') }
        $resById[[string](Get-Prop $b 'id')] = $info; $resByAppId[$info.AppId] = $info
    }
    $resIds = @(@($rolesBySp.Values | ForEach-Object { $_ } | ForEach-Object { [string](Get-Prop $_ 'resourceId') }) + @($grantsByClient.Values | ForEach-Object { $_ } | ForEach-Object { [string](Get-Prop $_ 'resourceId') }) | Where-Object { $_ } | Sort-Object -Unique)
    $req = @(for ($i = 0; $i -lt $resIds.Count; $i++) { @{ Id = "rs$i"; Url = "/servicePrincipals/$($resIds[$i])?`$select=id,appId,displayName,appRoles,oauth2PermissionScopes" } })
    $resp = Invoke-GraphGetBatch -Requests $req -Version 'v1.0'
    foreach ($k in $resp.Keys) { if ($resp[$k].Status -eq 200) { & $addRes $resp[$k].Body } }
    $resAppIds = @($appByAppId.Values | ForEach-Object { @(Get-Prop $_ 'requiredResourceAccess' | Where-Object { $_ }) } | ForEach-Object { [string](Get-Prop $_ 'resourceAppId') } | Where-Object { $_ -and -not $resByAppId.ContainsKey($_) } | Sort-Object -Unique)
    $req = @(for ($i = 0; $i -lt $resAppIds.Count; $i++) { @{ Id = "rp$i"; Url = "/servicePrincipals(appId='$($resAppIds[$i])')?`$select=id,appId,displayName,appRoles,oauth2PermissionScopes" } })
    $resp = Invoke-GraphGetBatch -Requests $req -Version 'v1.0'
    foreach ($k in $resp.Keys) { if ($resp[$k].Status -eq 200) { & $addRes $resp[$k].Body } }

    # SCIM provisioning jobs (needs Synchronization.Read.All) on enterprise apps that can have them
    $syncBySp = @{}; $provisioningNote = ''
    if (-not $SkipProvisioning) {
        $cands = @($spByAppId.Values | Where-Object {
                (Get-Prop $_ 'servicePrincipalType') -eq 'Application' -and
                (@(Get-Prop $_ 'tags' | Where-Object { $_ -match '^WindowsAzureActiveDirectory(GalleryApplication|CustomSingleSignOnApplication|IntegratedApp)' }).Count -or (Get-Prop $_ 'preferredSingleSignOnMode'))
            } | ForEach-Object { [string](Get-Prop $_ 'id') } | Sort-Object -Unique)
        $req = @(for ($i = 0; $i -lt $cands.Count; $i++) { @{ Id = "sy$i"; Url = "/servicePrincipals/$($cands[$i])/synchronization/jobs" } })
        $resp = Invoke-GraphGetBatch -Requests $req -Version 'v1.0'
        $denied = 0
        for ($i = 0; $i -lt $cands.Count; $i++) {
            $r = $resp["sy$i"]
            if ($r -and $r.Status -eq 200) { $syncBySp[$cands[$i]] = @(Get-Prop $r.Body 'value' | Where-Object { $_ }) }
            elseif ($r -and $r.Status -in 401, 403) { $denied++ }
        }
        if ($denied) { $provisioningNote = 'Not checked (needs Synchronization.Read.All)'; Write-Warning "Couldn't read provisioning jobs for $denied app(s): grant Synchronization.Read.All (or connect with that scope) to see SCIM provisioning." }
    } else { $provisioningNote = 'Not checked (-SkipProvisioning)' }

    $levelRank = @{ None = 0; Low = 1; Medium = 2; High = 3; Critical = 4 }
    foreach ($appId in @($pending | ForEach-Object { $_.AppId } | Where-Object { $_ } | Sort-Object -Unique)) {
        $sp = $spByAppId[$appId]; $app = $appByAppId[$appId]
        $spId = [string](Get-Prop $sp 'id')
        $sign = Get-SignInSummary -AppId $appId

        # Granted application permissions
        $appPerms = @(foreach ($ra in @($rolesBySp[$spId] | Where-Object { $_ })) {
                $res = $resById[[string](Get-Prop $ra 'resourceId')]
                $resName = if ($res) { $res.Name } else { [string](Get-Prop $ra 'resourceDisplayName') }
                $val = if ($res -and $res.Roles.ContainsKey([string](Get-Prop $ra 'appRoleId'))) { $res.Roles[[string](Get-Prop $ra 'appRoleId')] } elseif ([string](Get-Prop $ra 'appRoleId') -eq '00000000-0000-0000-0000-000000000000') { 'Default access' } else { [string](Get-Prop $ra 'appRoleId') }
                $risk = Get-PermissionRisk -Resource $resName -ResourceAppId $(if ($res) { $res.AppId } else { '' }) -Permission $val -Kind 'Application'
                [pscustomobject]@{ Resource = $resName; Permission = $val; Kind = 'Application'; Level = $risk.Level; Consent = 'admin' }
            })
        # Granted delegated permissions
        $delPerms = @(foreach ($g in @($(if ($spId -and $grantsByClient.ContainsKey($spId)) { $grantsByClient[$spId] }) | Where-Object { $_ })) {
                $res = $resById[[string](Get-Prop $g 'resourceId')]
                $resName = if ($res) { $res.Name } else { [string](Get-Prop $g 'resourceId') }
                $admin = (Get-Prop $g 'consentType') -eq 'AllPrincipals'
                foreach ($s in @(([string](Get-Prop $g 'scope')) -split '\s+' | Where-Object { $_ })) {
                    $risk = Get-PermissionRisk -Resource $resName -ResourceAppId $(if ($res) { $res.AppId } else { '' }) -Permission $s -Kind 'Delegated' -AdminConsent:$admin
                    [pscustomobject]@{ Resource = $resName; Permission = $s; Kind = 'Delegated'; Level = $risk.Level; Consent = $(if ($admin) { 'admin' } else { 'user' }) }
                }
            })
        # Merge user consents of the same permission ("3 users")
        $delGroups = @($delPerms | Group-Object Resource, Permission, Consent | ForEach-Object { $f = $_.Group[0]; [pscustomobject]@{ Resource = $f.Resource; Permission = $f.Permission; Kind = 'Delegated'; Level = $f.Level; Consent = $f.Consent; Count = $_.Count } })
        # Requested (configured) on the app registration
        $configured = @(foreach ($rra in @(Get-Prop $app 'requiredResourceAccess' | Where-Object { $_ })) {
                $res = $resByAppId[[string](Get-Prop $rra 'resourceAppId')]
                foreach ($ra in @(Get-Prop $rra 'resourceAccess' | Where-Object { $_ })) {
                    $id = [string](Get-Prop $ra 'id'); $isRole = (Get-Prop $ra 'type') -eq 'Role'
                    $name = if ($res) { if ($isRole) { $res.Roles[$id] } else { $res.Scopes[$id] } } else { $null }
                    [pscustomobject]@{ Resource = $(if ($res) { $res.Name } else { [string](Get-Prop $rra 'resourceAppId') }); Permission = $(if ($name) { $name } else { $id }); Kind = $(if ($isRole) { 'Application' } else { 'Delegated' }) }
                }
            })
        $notGranted = @($configured | Where-Object { $c = $_; $c.Kind -eq 'Application' -and -not @($appPerms | Where-Object { $_.Resource -eq $c.Resource -and $_.Permission -eq $c.Permission }).Count })

        # Purpose (broad indicators)
        $tags = @(@(Get-Prop $sp 'tags') + @(Get-Prop $app 'tags') | Where-Object { $_ })
        $sso = [string](Get-Prop $sp 'preferredSingleSignOnMode')
        $web = @(@(Get-Prop (Get-Prop $app 'web') 'redirectUris') + @(Get-Prop $sp 'replyUrls') | Where-Object { $_ -and $_ -match '^https?://' })
        $spa = @(Get-Prop (Get-Prop $app 'spa') 'redirectUris' | Where-Object { $_ })
        $public = @(Get-Prop (Get-Prop $app 'publicClient') 'redirectUris' | Where-Object { $_ })
        $exposes = @(Get-Prop (Get-Prop $app 'api') 'oauth2PermissionScopes' | Where-Object { $_ }).Count + @(Get-Prop $app 'appRoles' | Where-Object { $_ -and @(Get-Prop $_ 'allowedMemberTypes') -contains 'Application' }).Count
        $signInScopes = @($delGroups | Where-Object { $_.Permission -in 'openid', 'profile', 'email', 'offline_access', 'User.Read' })
        $jobs = @($(if ($spId) { $syncBySp[$spId] }) | Where-Object { $_ })
        $purposes = [System.Collections.Generic.List[string]]::new()
        if ($sso -eq 'saml') { $purposes.Add('SAML SSO') }
        if ($sso -eq 'password') { $purposes.Add('Password SSO') }
        if ($tags -contains 'WindowsAzureActiveDirectoryOnPremApp') { $purposes.Add('App Proxy (on-premises app)') }
        if ($jobs.Count) { $purposes.Add('Provisioning (SCIM)') }
        if ($sso -eq 'oidc' -or ($web.Count -and ($signInScopes.Count -or $sign.LastDelegatedClientSignIn))) { $purposes.Add('OIDC / OAuth SSO') }
        if ($web.Count -and 'OIDC / OAuth SSO' -notin $purposes -and $sso -notin 'saml', 'password') { $purposes.Add('Web app') }
        if ($spa.Count) { $purposes.Add('Single-page app') }
        if ($public.Count -or (Get-Prop $app 'isFallbackPublicClient')) { $purposes.Add('Mobile / desktop app') }
        if ($appPerms.Count -or $sign.LastAppOnlyClientSignIn) { $purposes.Add('Background service (app-only)') }
        if ($exposes) { $purposes.Add('API') }
        if ((Get-Prop $sp 'servicePrincipalType') -eq 'ManagedIdentity') { $purposes.Add('Managed identity') }
        if (-not $purposes.Count) { $purposes.Add('Unclear') }

        # Privilege assessment
        $granted = @($appPerms) + @($delGroups)
        $top = ($granted | Sort-Object { $levelRank[$_.Level] } -Descending | Select-Object -First 1)
        $level = if ($top) { $top.Level } else { 'None' }
        $hi = @($granted | Where-Object { $levelRank[$_.Level] -ge 3 })
        $hiApp = @($appPerms | Where-Object { $levelRank[$_.Level] -ge 3 })
        $findings = [System.Collections.Generic.List[string]]::new(); $recs = [System.Collections.Generic.List[string]]::new()
        $over = 'No'
        if ($hi.Count) { $findings.Add("$($hi.Count) high-impact permission(s): $(($hi | Select-Object -First 6 | ForEach-Object { "$($_.Permission) ($($_.Level))" }) -join ', ')$(if ($hi.Count -gt 6) { ' ...' })"); $over = 'Possibly' }
        $days = if ($sign.LastSignIn) { [int]($now - $sign.LastSignIn).TotalDays } else { $null }
        if ($hi.Count -and $signInDataAvailable -and ($null -eq $days -or $days -gt 90)) {
            $findings.Add("$(if ($null -eq $days) { 'Never signed in' } else { "Not used for $days days" }) but still holds high-impact permissions")
            $recs.Add('Remove the permissions (or the app) if it is no longer needed'); $over = 'Yes'
        }
        if ($hiApp.Count -and $signInDataAvailable -and -not $sign.LastAppOnlyClientSignIn) {
            $findings.Add('Application permissions granted but no app-only sign-ins recorded: they may be unused')
            $recs.Add('Check whether the app really calls the API as itself, and remove unused application permissions'); $over = 'Yes'
        }
        if (@($delGroups | Where-Object { $_.Consent -eq 'admin' -and $levelRank[$_.Level] -ge 2 }).Count -and $signInDataAvailable -and -not $sign.LastDelegatedClientSignIn) {
            $findings.Add('Admin-consented delegated permissions but no user sign-ins to the app recorded')
            $recs.Add('Revoke the admin consent if users no longer use the app'); if ($over -eq 'No') { $over = 'Possibly' }
        }
        if ($appPerms.Count -gt 10) { $findings.Add("$($appPerms.Count) application permissions: more than most apps need"); if ($over -eq 'No') { $over = 'Possibly' } }
        $publisher = [string](Get-Prop $sp 'appOwnerOrganizationId')
        if ($hiApp.Count -and $publisher -and $publisher -ne $context.TenantId -and $publisher -notin $MicrosoftTenantIds) {
            $findings.Add('Third-party (multi-tenant) app with high-impact application permissions in your tenant')
            $recs.Add('Confirm with the vendor that each application permission is needed')
        }
        $secrets = @(@(Get-Prop $app 'passwordCredentials') + @(Get-Prop $sp 'passwordCredentials') | Where-Object { $_ }).Count
        if ($hiApp.Count -and $secrets) { $findings.Add('Authenticates with client secrets'); $recs.Add('Use a certificate or a managed identity / federated credential instead of secrets') }
        $ownerCount = @(@(Get-Prop $app 'owners') + @(Get-Prop $sp 'owners') | Where-Object { $_ -and (Get-Prop $_ '@odata.type') -eq '#microsoft.graph.user' }).Count
        if (@($appPerms | Where-Object { $_.Level -eq 'Critical' }).Count -and $ownerCount) {
            $findings.Add("$ownerCount user owner(s) can add credentials to this app and so use its critical permissions")
            $recs.Add('Remove owners who do not need it, or protect them as privileged accounts')
        }
        if ($spId -and $rolesFailed.ContainsKey($spId)) { $findings.Add("Application permissions couldn't be read: the assessment may be incomplete") }
        if ($notGranted.Count) { $findings.Add("$($notGranted.Count) requested application permission(s) not granted (admin consent pending)") }
        if ($hi.Count -and -not $recs.Count) { $recs.Add('Confirm each high-impact permission is needed, and prefer narrower ones (e.g. Sites.Selected, Mail.* with an application access policy)') }
        $ms = $msByAppId[$appId]
        if ($ms) {
            # Microsoft apps aren't deletion candidates. First-party permissions are managed by
            # Microsoft; for apps a Microsoft service created, change permissions only through that service.
            $kept = @($recs | Where-Object { $_ -notmatch '\(or the app\)' })
            $recs = [System.Collections.Generic.List[string]]::new()
            if ($ms.Kind -eq 'First-party') {
                $over = 'No'
                $recs.Add('Microsoft first-party app: keep it, and leave its permissions as Microsoft set them')
            } else {
                $recs.Add('Keep this app (created by a Microsoft service): change its permissions only through the service that manages it')
                foreach ($r in $kept) { $recs.Add($r) }
            }
        }

        $fmt = { param($list, [switch]$Del) @($list | Sort-Object { -$levelRank[$_.Level] }, Resource, Permission | ForEach-Object {
                    $extra = if ($Del) { if ($_.Consent -eq 'admin') { ', admin consent' } else { ", $($_.Count) user$(if ($_.Count -ne 1) { 's' })" } } else { '' }
                    "$($_.Resource)/$($_.Permission) ($($_.Level)$extra)" }) -join '; ' }
        $permByAppId[$appId] = [ordered]@{
            Purposes                  = ($purposes -join '; ')
            SsoMode                   = $sso
            Provisioning              = $(if ($jobs.Count) { (@($jobs | ForEach-Object { "$(Get-Prop $_ 'templateId') ($(Get-Prop (Get-Prop $_ 'status') 'code'))" }) -join '; ') } elseif ($provisioningNote -and $spId) { $provisioningNote } else { '' })
            ApplicationPermissions    = (& $fmt $appPerms)
            DelegatedPermissions      = (& $fmt $delGroups -Del)
            ConfiguredPermissions     = (@($configured | ForEach-Object { "$($_.Resource)/$($_.Permission) ($($_.Kind))" }) -join '; ')
            ApplicationPermissionCount = $appPerms.Count
            DelegatedPermissionCount  = @($delGroups).Count
            PrivilegeRisk             = $level
            OverPrivileged            = $over
            PrivilegeFindings         = ($findings -join '; ')
            PrivilegeRecommendation   = ((@($recs) | Select-Object -Unique) -join '; ')
        }
    }
    Write-Host "  Permissions assessed for $($permByAppId.Count) app(s): $(@($permByAppId.Values | Where-Object { $_.PrivilegeRisk -in 'Critical', 'High' }).Count) with high-impact permissions."
}
foreach ($p in $pending) {
    $v = if ($p.AppId -and $permByAppId.ContainsKey($p.AppId)) { $permByAppId[$p.AppId] } else { $null }
    foreach ($k in 'Purposes', 'SsoMode', 'Provisioning', 'ApplicationPermissions', 'DelegatedPermissions', 'ConfiguredPermissions', 'ApplicationPermissionCount', 'DelegatedPermissionCount', 'PrivilegeRisk', 'OverPrivileged', 'PrivilegeFindings', 'PrivilegeRecommendation') {
        $p.Extra[$k] = if ($v) { $v[$k] } elseif ($SkipPermissions -and $k -eq 'PrivilegeRisk') { 'Not checked' } else { '' }
    }
}

# Most recent users per app, from the sign-in logs. Only apps with delegated (user) sign-ins
# in the period according to the sign-in activity report are queried.
$recent = @{}
if ($IncludeRecentUsers -and -not $SkipRecentUsers -and $signInDataAvailable) {
    $cutoff = [datetime]::UtcNow.AddDays(-$RecentSignInDays)
    $apps = foreach ($appId in @($pending | ForEach-Object { $_.AppId } | Where-Object { $_ } | Sort-Object -Unique)) {
        $s = Get-SignInSummary -AppId $appId
        # Search as the client first (users signing in to the app), then as a resource (an API the app's users call)
        $fields = @(
            if ($s.LastDelegatedClientSignIn -and $s.LastDelegatedClientSignIn -ge $cutoff) { @{ Field = 'appId'; Last = $s.LastDelegatedClientSignIn } }
            if ($s.LastDelegatedResourceSignIn -and $s.LastDelegatedResourceSignIn -ge $cutoff) { @{ Field = 'resourceId'; Last = $s.LastDelegatedResourceSignIn } }
        )
        if ($fields.Count) { @{ AppId = $appId; Fields = $fields } }
    }
    $apps = @($apps)
    Write-Host "Reading recent user sign-ins for $($apps.Count) apps with user activity in the last $RecentSignInDays days..." -ForegroundColor Cyan
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if ($apps.Count) { $recent = Get-RecentUsersForApps -Apps $apps }
    Write-Host "  done in $([math]::Round($sw.Elapsed.TotalSeconds))s."
}
foreach ($p in $pending) {
    $r = if ($p.AppId) { $recent[$p.AppId] } else { $null }
    if ($r) {
        $p.Extra.RecentUsers = (@($r.Users | ForEach-Object { "$($_.Name) <$($_.Upn)> | $($_.When.ToString('yyyy-MM-ddTHH:mm:ssZ')) | $($_.Type)$(if ($_.Auth) { ' | ' + $_.Auth })" }) -join '; ')
        $p.Extra.LastUserSignIn = $(if ($r.Users.Count) { $r.Users[0].When } else { $null })
        $p.Extra.RecentUsersStatus = if ($r.Note) { $r.Note } elseif ($r.Users.Count) { 'OK' } else { "No successful user sign-ins found in the last $RecentSignInDays days" }
    } else {
        $p.Extra.RecentUsers = ''
        $p.Extra.LastUserSignIn = $null
        $p.Extra.RecentUsersStatus = if (-not $IncludeRecentUsers -or $SkipRecentUsers) { 'Not checked (run with -IncludeRecentUsers)' } elseif (-not $signInDataAvailable) { 'Not checked (no sign-in activity data)' } else { "No user sign-ins in the last $RecentSignInDays days" }
    }
}

foreach ($p in $pending) {
    $results.Add((New-ResultRow -ObjectType $p.ObjectType -Object $p.Object -AppId $p.AppId -Owners $p.Owners -Extra $p.Extra))
}

$results = $results | Sort-Object ObjectType, DisplayName

if ($OutputPath) {
    # Write dates as ISO 8601 UTC so the CSV is unambiguous whatever the locale
    # (the dashboard in this folder relies on that).
    $reportTime = $now.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $results | ForEach-Object {
        $copy = [ordered]@{}
        foreach ($prop in $_.PSObject.Properties) {
            $copy[$prop.Name] = if ($prop.Value -is [datetime]) { $prop.Value.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $prop.Value }
        }
        $copy.ReportGeneratedUtc = $reportTime
        [pscustomobject]$copy
    } | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Host "Report exported to $((Resolve-Path $OutputPath).Path)" -ForegroundColor Green
}

$results

#endregion
