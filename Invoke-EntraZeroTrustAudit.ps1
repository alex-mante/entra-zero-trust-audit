<#
.SYNOPSIS
    Read-only Microsoft Entra ID Zero Trust posture audit.

.DESCRIPTION
    Collects, WITHOUT MAKING ANY CHANGES:
      1. MFA registration status       (authentication methods registration report)
      2. Legacy authentication usage   (sign-in logs, last N days)
      3. Conditional Access policies   (state, grants, legacy-auth blocking coverage)
      4. Privileged role assignments   (active incl. permanent vs PIM-eligible)

    Exports CSV files plus a single HTML summary report.

    STRICTLY READ-ONLY: requests only *.Read.* delegated Graph scopes and issues only GET calls.

.PARAMETER OutputPath
    Folder for the reports. Default: ./EntraZeroTrustAudit-<timestamp> next to the script.

.PARAMETER SignInLookbackDays
    Days of sign-in logs to inspect for legacy authentication (Entra ID P1 retains 30 days). Default 7.

.PARAMETER IncludeGuests
    Include guest users in the MFA registration analysis. Default: members only.

.PARAMETER DisconnectWhenDone
    Disconnect the Graph session at the end.

.EXAMPLE
    ./Invoke-EntraZeroTrustAudit.ps1
    ./Invoke-EntraZeroTrustAudit.ps1 -SignInLookbackDays 30 -IncludeGuests -OutputPath C:\Reports

.NOTES
    Requires : Microsoft.Graph.Authentication module (PowerShell 7; Windows PowerShell 5.1 is untested)
               Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
    Scopes   : AuditLog.Read.All, Policy.Read.All, RoleManagement.Read.Directory,
               RoleAssignmentSchedule.Read.Directory, RoleEligibilitySchedule.Read.Directory,
               User.Read.All
    Licence  : Registration details and sign-in logs via Graph require Microsoft Entra ID P1/P2.
    Roles    : Global Reader recommended. Reports Reader alone is NOT enough (it cannot read Conditional
               Access policies or role assignments). Security Reader may also work (untested).
    Consent  : The first run needs an admin (e.g. Global Administrator) to consent to the six delegated scopes.
    Author   : Alex Mante - portfolio sample
#>

[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path $PSScriptRoot ('EntraZeroTrustAudit-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [ValidateRange(1, 30)]
    [int]$SignInLookbackDays = 7,
    [switch]$IncludeGuests,
    [switch]$DisconnectWhenDone
)

$ErrorActionPreference = 'Stop'
$script:Findings = New-Object System.Collections.Generic.List[object]
$script:SectionStatus = [ordered]@{}

function Add-Finding {
    param(
        [ValidateSet('High', 'Medium', 'Low', 'Info')][string]$Severity,
        [string]$Area,
        [string]$Finding
    )
    $script:Findings.Add([pscustomobject]@{ Severity = $Severity; Area = $Area; Finding = $Finding })
}

function Get-GraphCollection {
    <# GET a Graph collection and follow @odata.nextLink. Read-only. #>
    param([Parameter(Mandatory)][string]$Uri)
    $items = New-Object System.Collections.Generic.List[object]
    $next = $Uri
    while ($next) {
        $response = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject
        if ($null -ne $response.value) {
            foreach ($v in $response.value) { $items.Add($v) }
        }
        else {
            $items.Add($response)
        }
        $next = $response.'@odata.nextLink'
    }
    return $items
}

function ConvertTo-HtmlEncoded {
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function ConvertTo-HtmlTable {
    param([object[]]$Rows, [string]$EmptyMessage = 'No data.')
    $Rows = @($Rows)
    if ($Rows.Count -eq 0) { return "<p class='muted'>$(ConvertTo-HtmlEncoded $EmptyMessage)</p>" }
    $cols = $Rows[0].PSObject.Properties.Name
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<table><thead><tr>')
    foreach ($c in $cols) { [void]$sb.Append("<th>$(ConvertTo-HtmlEncoded $c)</th>") }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in $Rows) {
        [void]$sb.Append('<tr>')
        foreach ($c in $cols) {
            $val = $r.$c
            if ($val -is [array]) { $val = $val -join ', ' }
            $cls = ''
            if ($c -eq 'Severity') { $cls = " class='sev-" + ([string]$val).ToLowerInvariant() + "'" }
            [void]$sb.Append("<td$cls>$(ConvertTo-HtmlEncoded $val)</td>")
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table>')
    return $sb.ToString()
}

# -----------------------------------------------------------------------------
# Connect (read-only scopes)
# -----------------------------------------------------------------------------
if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    throw 'Microsoft.Graph.Authentication is not installed. Run: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
}
Import-Module Microsoft.Graph.Authentication

$readOnlyScopes = @(
    'AuditLog.Read.All',
    'Policy.Read.All',
    'RoleManagement.Read.Directory',
    'RoleAssignmentSchedule.Read.Directory',
    'RoleEligibilitySchedule.Read.Directory',
    'User.Read.All'
)

$context = Get-MgContext
$missing = @()
if ($context) { $missing = @($readOnlyScopes | Where-Object { $context.Scopes -notcontains $_ }) }
if (-not $context -or $missing.Count -gt 0) {
    Write-Verbose 'Connecting to Microsoft Graph with read-only scopes...'
    Connect-MgGraph -Scopes $readOnlyScopes -NoWelcome
    $context = Get-MgContext
}

Write-Host "Connected to tenant $($context.TenantId) as $($context.Account)" -ForegroundColor Cyan

if (-not (Test-Path $OutputPath)) { New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null }

$graphBase = 'https://graph.microsoft.com/v1.0'
$betaBase  = 'https://graph.microsoft.com/beta'

# -----------------------------------------------------------------------------
# Reference data: users
# -----------------------------------------------------------------------------
$usersById = @{}
try {
    $users = Get-GraphCollection -Uri "$graphBase/users?`$select=id,displayName,userPrincipalName,accountEnabled,userType&`$top=999"
    foreach ($u in $users) { $usersById[$u.id] = $u }
}
catch {
    Write-Warning "Could not read users: $($_.Exception.Message)"
}

function Resolve-PrincipalName {
    param([string]$Id)
    if ($Id -and $usersById.ContainsKey($Id)) {
        $u = $usersById[$Id]
        return "$($u.displayName) <$($u.userPrincipalName)>"
    }
    return $Id
}

# -----------------------------------------------------------------------------
# 1. MFA registration
# -----------------------------------------------------------------------------
$mfaRows = @()
try {
    Write-Host 'Auditing MFA registration...' -ForegroundColor Cyan
    $reg = Get-GraphCollection -Uri "$graphBase/reports/authenticationMethods/userRegistrationDetails"
    $mfaRows = foreach ($r in $reg) {
        if (-not $IncludeGuests -and $r.userType -eq 'guest') { continue }
        $enabled = $true
        if ($usersById.ContainsKey($r.id)) { $enabled = [bool]$usersById[$r.id].accountEnabled }
        [pscustomobject]@{
            UserPrincipalName = $r.userPrincipalName
            DisplayName       = $r.userDisplayName
            UserType          = $r.userType
            AccountEnabled    = $enabled
            IsAdmin           = [bool]$r.isAdmin
            MfaRegistered     = [bool]$r.isMfaRegistered
            MfaCapable        = [bool]$r.isMfaCapable
            SsprRegistered    = [bool]$r.isSsprRegistered
            Passwordless      = [bool]$r.isPasswordlessCapable
            MethodsRegistered = (@($r.methodsRegistered) -join '; ')
            DefaultMethod     = $r.defaultMfaMethod
            LastUpdated       = $r.lastUpdatedDateTime
        }
    }
    $mfaRows = @($mfaRows)
    $enabledRows   = @($mfaRows | Where-Object { $_.AccountEnabled })
    $notRegistered = @($enabledRows | Where-Object { -not $_.MfaRegistered })
    $adminsNoMfa   = @($enabledRows | Where-Object { $_.IsAdmin -and -not $_.MfaRegistered })

    if ($adminsNoMfa.Count -gt 0) {
        Add-Finding High 'MFA' "$($adminsNoMfa.Count) enabled admin account(s) have no MFA method registered."
    }
    if ($notRegistered.Count -gt 0) {
        Add-Finding Medium 'MFA' "$($notRegistered.Count) of $($enabledRows.Count) enabled user(s) have no MFA method registered."
    }
    if ($enabledRows.Count -gt 0 -and $notRegistered.Count -eq 0) {
        Add-Finding Info 'MFA' 'All enabled users in scope have an MFA method registered.'
    }
    $script:SectionStatus['MFA registration'] = 'OK'
}
catch {
    $script:SectionStatus['MFA registration'] = "Failed: $($_.Exception.Message)"
    Add-Finding Info 'MFA' "MFA registration report unavailable (needs Entra ID P1 and AuditLog.Read.All): $($_.Exception.Message)"
}
$mfaRows | Export-Csv -Path (Join-Path $OutputPath 'MfaRegistration.csv') -Encoding UTF8

# -----------------------------------------------------------------------------
# 2. Legacy authentication (sign-in logs)
# -----------------------------------------------------------------------------
$legacyRows = @()
$legacyClients = @(
    'Other clients', 'Exchange ActiveSync', 'IMAP4', 'POP3', 'SMTP', 'Authenticated SMTP',
    'MAPI Over HTTP', 'Outlook Anywhere (RPC over HTTP)', 'Exchange Web Services',
    'AutoDiscover', 'Offline Address Book', 'Exchange Online PowerShell'
)
try {
    Write-Host "Auditing legacy authentication (last $SignInLookbackDays day(s))..." -ForegroundColor Cyan
    $since = (Get-Date).ToUniversalTime().AddDays(-$SignInLookbackDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
    # Filter on the server so only legacy-client sign-ins are downloaded, not every sign-in in the window.
    # If the tenant rejects the combined filter, fall back to a date-only filter and filter locally.
    $clientFilter = '(' + (($legacyClients | ForEach-Object { "clientAppUsed eq '$_'" }) -join ' or ') + ')'
    $serverFilter = [uri]::EscapeDataString("createdDateTime ge $since and $clientFilter")
    $dateFilter   = [uri]::EscapeDataString("createdDateTime ge $since")
    $serverSide   = $true
    # Beta sign-ins include both interactive and non-interactive sign-ins, where most legacy protocols appear.
    try {
        $signIns = Get-GraphCollection -Uri "$betaBase/auditLogs/signIns?`$filter=$serverFilter&`$top=999"
    }
    catch {
        Write-Warning "Server-side legacy client filter failed ($($_.Exception.Message)). Falling back to a date-only filter; this can be slow on large tenants."
        $serverSide = $false
        $signIns = Get-GraphCollection -Uri "$betaBase/auditLogs/signIns?`$filter=$dateFilter&`$top=999"
    }

    $legacy = @($signIns | Where-Object { $legacyClients -contains $_.clientAppUsed })
    $legacyRows = foreach ($s in $legacy) {
        [pscustomobject]@{
            CreatedDateTime   = $s.createdDateTime
            UserPrincipalName = $s.userPrincipalName
            ClientAppUsed     = $s.clientAppUsed
            AppDisplayName    = $s.appDisplayName
            Result            = if ($s.status.errorCode -eq 0) { 'Success' } else { "Failure ($($s.status.errorCode))" }
            FailureReason     = $s.status.failureReason
            ConditionalAccess = $s.conditionalAccessStatus
            IPAddress         = $s.ipAddress
            Location          = (@($s.location.city, $s.location.countryOrRegion) | Where-Object { $_ }) -join ', '
        }
    }
    $legacyRows = @($legacyRows)
    $legacySuccess = @($legacyRows | Where-Object { $_.Result -eq 'Success' })
    $legacyUsers = @($legacyRows | Select-Object -ExpandProperty UserPrincipalName -Unique)

    if ($legacySuccess.Count -gt 0) {
        Add-Finding High 'Legacy auth' "$($legacySuccess.Count) successful legacy authentication sign-in(s) in the last $SignInLookbackDays day(s) across $($legacyUsers.Count) user(s)."
    }
    elseif ($legacyRows.Count -gt 0) {
        Add-Finding Low 'Legacy auth' "$($legacyRows.Count) legacy authentication attempt(s), none successful."
    }
    else {
        Add-Finding Info 'Legacy auth' "No legacy authentication sign-ins found in the last $SignInLookbackDays day(s)."
    }
    $evaluated = if ($serverSide) { "$(@($signIns).Count) legacy-client sign-ins returned by server-side filter" } else { "$(@($signIns).Count) sign-ins evaluated locally (server-side filter unavailable)" }
    $script:SectionStatus['Legacy authentication'] = "OK ($evaluated)"
}
catch {
    $script:SectionStatus['Legacy authentication'] = "Failed: $($_.Exception.Message)"
    Add-Finding Info 'Legacy auth' "Sign-in logs unavailable (needs Entra ID P1 and AuditLog.Read.All): $($_.Exception.Message)"
}
$legacyRows | Export-Csv -Path (Join-Path $OutputPath 'LegacyAuthentication.csv') -Encoding UTF8

# -----------------------------------------------------------------------------
# 3. Conditional Access policies
# -----------------------------------------------------------------------------
$caRows = @()
try {
    Write-Host 'Auditing Conditional Access policies...' -ForegroundColor Cyan
    $policies = Get-GraphCollection -Uri "$graphBase/identity/conditionalAccess/policies"

    $caRows = foreach ($p in $policies) {
        $clients = @($p.conditions.clientAppTypes)
        $blocksLegacy = (@($p.grantControls.builtInControls) -contains 'block') -and
                        (($clients -contains 'exchangeActiveSync') -or ($clients -contains 'other'))
        $requiresMfa = (@($p.grantControls.builtInControls) -contains 'mfa') -or
                       ($null -ne $p.grantControls.authenticationStrength)
        $session = ''
        if ($p.sessionControls) {
            $session = (@($p.sessionControls.PSObject.Properties | Where-Object { $null -ne $_.Value -and $_.Name -notlike '@*' } | ForEach-Object { $_.Name }) -join '; ')
        }
        [pscustomobject]@{
            DisplayName       = $p.displayName
            State             = $p.state
            IncludeUsers      = (@($p.conditions.users.includeUsers) -join '; ')
            ExcludeUsers      = (@($p.conditions.users.excludeUsers) -join '; ')
            IncludeApps       = (@($p.conditions.applications.includeApplications) -join '; ')
            ClientAppTypes    = ($clients -join '; ')
            GrantControls     = (@($p.grantControls.builtInControls) -join '; ')
            GrantOperator     = $p.grantControls.operator
            RequiresMfa       = [bool]$requiresMfa
            BlocksLegacyAuth  = [bool]$blocksLegacy
            SessionControls   = $session
            ModifiedDateTime  = $p.modifiedDateTime
        }
    }
    $caRows = @($caRows)

    $enabled     = @($caRows | Where-Object { $_.State -eq 'enabled' })
    $reportOnly  = @($caRows | Where-Object { $_.State -eq 'enabledForReportingButNotEnforced' })
    $disabled    = @($caRows | Where-Object { $_.State -eq 'disabled' })

    if ($caRows.Count -eq 0) {
        Add-Finding High 'Conditional Access' 'No Conditional Access policies exist. Security defaults may be in use - verify separately.'
    }
    if ($enabled.Count -gt 0 -and -not ($enabled | Where-Object { $_.BlocksLegacyAuth })) {
        Add-Finding High 'Conditional Access' 'No enabled Conditional Access policy blocks legacy authentication clients.'
    }
    if ($enabled.Count -gt 0 -and -not ($enabled | Where-Object { $_.RequiresMfa })) {
        Add-Finding High 'Conditional Access' 'No enabled Conditional Access policy requires MFA (or an authentication strength).'
    }
    if ($reportOnly.Count -gt 0) {
        Add-Finding Low 'Conditional Access' "$($reportOnly.Count) policy(ies) are report-only."
    }
    if ($disabled.Count -gt 0) {
        Add-Finding Low 'Conditional Access' "$($disabled.Count) policy(ies) are disabled."
    }
    $withExclusions = @($enabled | Where-Object { $_.ExcludeUsers })
    if ($withExclusions.Count -gt 0) {
        Add-Finding Medium 'Conditional Access' "$($withExclusions.Count) enabled policy(ies) exclude specific users - confirm exclusions are break-glass accounts only."
    }
    $script:SectionStatus['Conditional Access'] = "OK ($($caRows.Count) policies)"
}
catch {
    $script:SectionStatus['Conditional Access'] = "Failed: $($_.Exception.Message)"
    Add-Finding Info 'Conditional Access' "Conditional Access policies unavailable (needs Policy.Read.All): $($_.Exception.Message)"
}
$caRows | Export-Csv -Path (Join-Path $OutputPath 'ConditionalAccessPolicies.csv') -Encoding UTF8

# -----------------------------------------------------------------------------
# 4. Privileged role assignments (active vs PIM eligible)
# -----------------------------------------------------------------------------
$privRows = @()
$privilegedRoleNames = @(
    'Global Administrator', 'Privileged Role Administrator', 'Privileged Authentication Administrator',
    'Security Administrator', 'Conditional Access Administrator', 'Exchange Administrator',
    'SharePoint Administrator', 'User Administrator', 'Helpdesk Administrator',
    'Authentication Administrator', 'Intune Administrator', 'Application Administrator',
    'Cloud Application Administrator', 'Hybrid Identity Administrator', 'Billing Administrator',
    'Global Reader'
)
try {
    Write-Host 'Auditing privileged role assignments...' -ForegroundColor Cyan
    $roleDefs = Get-GraphCollection -Uri "$graphBase/roleManagement/directory/roleDefinitions?`$select=id,displayName,templateId,isBuiltIn"
    $roleById = @{}
    foreach ($rd in $roleDefs) { $roleById[$rd.id] = $rd.displayName }

    # Active assignments (standing direct assignments + currently activated PIM assignments).
    # Wrapped separately so a licence or permission problem degrades this section instead of failing it.
    $active = @()
    $activeAvailable = $true
    try {
        $active = Get-GraphCollection -Uri "$graphBase/roleManagement/directory/roleAssignmentScheduleInstances?`$expand=principal"
    }
    catch {
        $activeAvailable = $false
        Add-Finding Info 'Privileged roles' "Could not read active role assignments (needs RoleAssignmentSchedule.Read.Directory, a role such as Global Reader, and possibly Entra ID P2): $($_.Exception.Message)"
    }

    # Eligible assignments (PIM, requires Entra ID P2)
    $eligible = @()
    $pimAvailable = $true
    try {
        $eligible = Get-GraphCollection -Uri "$graphBase/roleManagement/directory/roleEligibilityScheduleInstances?`$expand=principal"
    }
    catch {
        $pimAvailable = $false
        Add-Finding Info 'PIM' "Could not read PIM eligibility schedules (requires Entra ID P2): $($_.Exception.Message)"
    }

    $rows = New-Object System.Collections.Generic.List[object]

    foreach ($a in $active) {
        $roleName = $roleById[$a.roleDefinitionId]
        if ($privilegedRoleNames -notcontains $roleName) { continue }
        $principalName = if ($a.principal -and $a.principal.displayName) { [string]$a.principal.displayName } else { Resolve-PrincipalName $a.principalId }
        $principalType = if ($a.principal) { ($a.principal.'@odata.type' -replace '#microsoft.graph.', '') } else { '' }
        $assignmentType = [string]$a.assignmentType   # Assigned | Activated
        $end = $a.endDateTime
        $permanence = if ($assignmentType -eq 'Activated') { 'Time-bound (PIM activated)' }
                      elseif ($end) { 'Time-bound' }
                      else { 'Permanent' }
        $rows.Add([pscustomobject]@{
            RoleName        = $roleName
            Principal       = $principalName
            UPN             = if ($a.principal) { $a.principal.userPrincipalName } else { '' }
            PrincipalType   = $principalType
            State           = 'Active'
            AssignmentType  = $assignmentType
            MemberType      = $a.memberType
            Permanence      = $permanence
            StartDateTime   = $a.startDateTime
            EndDateTime     = $end
            DirectoryScope  = $a.directoryScopeId
        })
    }

    foreach ($e in $eligible) {
        $roleName = $roleById[$e.roleDefinitionId]
        if ($privilegedRoleNames -notcontains $roleName) { continue }
        $principalName = if ($e.principal -and $e.principal.displayName) { [string]$e.principal.displayName } else { Resolve-PrincipalName $e.principalId }
        $rows.Add([pscustomobject]@{
            RoleName        = $roleName
            Principal       = $principalName
            UPN             = if ($e.principal) { $e.principal.userPrincipalName } else { '' }
            PrincipalType   = if ($e.principal) { ($e.principal.'@odata.type' -replace '#microsoft.graph.', '') } else { '' }
            State           = 'Eligible'
            AssignmentType  = 'Eligible'
            MemberType      = $e.memberType
            Permanence      = if ($e.endDateTime) { 'Time-bound eligibility' } else { 'Permanent eligibility' }
            StartDateTime   = $e.startDateTime
            EndDateTime     = $e.endDateTime
            DirectoryScope  = $e.directoryScopeId
        })
    }
    $privRows = @($rows | Sort-Object RoleName, State, Principal)

    $gaActive    = @($privRows | Where-Object { $_.RoleName -eq 'Global Administrator' -and $_.State -eq 'Active' })
    $gaPermanent = @($gaActive | Where-Object { $_.Permanence -eq 'Permanent' })
    $permanentPriv = @($privRows | Where-Object { $_.State -eq 'Active' -and $_.Permanence -eq 'Permanent' })
    $eligibleRows  = @($privRows | Where-Object { $_.State -eq 'Eligible' })

    if ($activeAvailable -and $gaActive.Count -ge 5) {
        Add-Finding High 'Privileged roles' "$($gaActive.Count) active Global Administrators (Microsoft recommends fewer than 5)."
    }
    elseif ($activeAvailable -and $gaActive.Count -eq 1) {
        Add-Finding Medium 'Privileged roles' 'Only one active Global Administrator - ensure a cloud-only break-glass account exists.'
    }
    if ($activeAvailable -and $gaPermanent.Count -gt 2) {
        Add-Finding High 'Privileged roles' "$($gaPermanent.Count) permanent (standing) Global Administrator assignments - move admins to PIM-eligible where licensed."
    }
    if ($permanentPriv.Count -gt 0) {
        Add-Finding Medium 'Privileged roles' "$($permanentPriv.Count) permanent active privileged role assignment(s) in total."
    }
    if ($activeAvailable -and $pimAvailable -and $eligibleRows.Count -eq 0 -and $privRows.Count -gt 0) {
        Add-Finding Medium 'PIM' 'No PIM-eligible privileged assignments found - privileged access appears to be standing.'
    }
    if ($activeAvailable -and $pimAvailable) {
        $script:SectionStatus['Privileged roles'] = "OK ($($privRows.Count) privileged assignment rows)"
    }
    else {
        $missingParts = @(if (-not $activeAvailable) { 'active assignments' }; if (-not $pimAvailable) { 'PIM eligibility' }) -join ' and '
        $script:SectionStatus['Privileged roles'] = "Partial: $missingParts unavailable ($($privRows.Count) privileged assignment rows read)"
    }
}
catch {
    $script:SectionStatus['Privileged roles'] = "Failed: $($_.Exception.Message)"
    Add-Finding Info 'Privileged roles' "Role assignments unavailable (needs RoleManagement.Read.Directory): $($_.Exception.Message)"
}
$privRows | Export-Csv -Path (Join-Path $OutputPath 'PrivilegedRoleAssignments.csv') -Encoding UTF8

# -----------------------------------------------------------------------------
# Summary + HTML report
# -----------------------------------------------------------------------------
$sevOrder = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
$findingsSorted = @($script:Findings | Sort-Object @{ Expression = { $sevOrder[$_.Severity] } }, Area)
$findingsSorted | Export-Csv -Path (Join-Path $OutputPath 'Findings.csv') -Encoding UTF8

$statusRows = @(foreach ($k in $script:SectionStatus.Keys) { [pscustomobject]@{ Section = $k; Status = $script:SectionStatus[$k] } })

$countHigh = @($findingsSorted | Where-Object Severity -eq 'High').Count
$countMed  = @($findingsSorted | Where-Object Severity -eq 'Medium').Count
$countLow  = @($findingsSorted | Where-Object Severity -eq 'Low').Count

$enabledMfa = @($mfaRows | Where-Object { $_.AccountEnabled })
$mfaPct = if ($enabledMfa.Count -gt 0) { [math]::Round(100 * @($enabledMfa | Where-Object MfaRegistered).Count / $enabledMfa.Count, 1) } else { 'n/a' }

$summaryRows = @(
    [pscustomobject]@{ Metric = 'Users in MFA report (enabled)'; Value = $enabledMfa.Count }
    [pscustomobject]@{ Metric = 'MFA registered (%)'; Value = $mfaPct }
    [pscustomobject]@{ Metric = "Legacy auth sign-ins (last $SignInLookbackDays day(s))"; Value = @($legacyRows).Count }
    [pscustomobject]@{ Metric = 'Conditional Access policies'; Value = @($caRows).Count }
    [pscustomobject]@{ Metric = 'CA policies enabled'; Value = @($caRows | Where-Object State -eq 'enabled').Count }
    [pscustomobject]@{ Metric = 'Privileged role assignment rows'; Value = @($privRows).Count }
    [pscustomobject]@{ Metric = 'Findings: High / Medium / Low'; Value = "$countHigh / $countMed / $countLow" }
)
$summaryRows | Export-Csv -Path (Join-Path $OutputPath 'Summary.csv') -Encoding UTF8

$generated = Get-Date -Format 'yyyy-MM-dd HH:mm'
$html = @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Entra ID Zero Trust Audit</title>
<style>
 body { font-family: 'Segoe UI', Arial, sans-serif; margin: 2rem; color: #1f2328; background: #fafbfc; }
 h1 { margin-bottom: 0; } h2 { margin-top: 2rem; border-bottom: 2px solid #d0d7de; padding-bottom: .3rem; }
 .muted { color: #57606a; }
 table { border-collapse: collapse; width: 100%; background: #fff; font-size: 13px; }
 th, td { border: 1px solid #d0d7de; padding: 6px 8px; text-align: left; vertical-align: top; }
 th { background: #f0f3f6; }
 .sev-high { color: #fff; background: #cf222e; font-weight: 600; }
 .sev-medium { background: #fbca6b; font-weight: 600; }
 .sev-low { background: #ddf4ff; }
 .cards span { display: inline-block; padding: .4rem .8rem; margin-right: .5rem; border-radius: 6px; background: #fff; border: 1px solid #d0d7de; }
</style></head><body>
<h1>Microsoft Entra ID - Zero Trust Audit</h1>
<p class="muted">Tenant: $(ConvertTo-HtmlEncoded $context.TenantId) &middot; Generated: $generated &middot; Read-only report</p>
<div class="cards"><span>High: $countHigh</span><span>Medium: $countMed</span><span>Low: $countLow</span></div>
<h2>Summary</h2>
$(ConvertTo-HtmlTable $summaryRows)
<h2>Findings</h2>
$(ConvertTo-HtmlTable $findingsSorted 'No findings.')
<h2>Section status</h2>
$(ConvertTo-HtmlTable $statusRows)
<h2>MFA registration</h2>
$(ConvertTo-HtmlTable @($mfaRows | Select-Object UserPrincipalName, UserType, AccountEnabled, IsAdmin, MfaRegistered, Passwordless, MethodsRegistered) 'No MFA registration data.')
<h2>Legacy authentication sign-ins (last $SignInLookbackDays day(s))</h2>
$(ConvertTo-HtmlTable @($legacyRows | Select-Object -First 200) 'No legacy authentication sign-ins found.')
<h2>Conditional Access policies</h2>
$(ConvertTo-HtmlTable @($caRows | Select-Object DisplayName, State, IncludeUsers, ExcludeUsers, ClientAppTypes, GrantControls, RequiresMfa, BlocksLegacyAuth) 'No Conditional Access policies found.')
<h2>Privileged role assignments</h2>
$(ConvertTo-HtmlTable @($privRows | Select-Object RoleName, Principal, UPN, PrincipalType, State, Permanence, EndDateTime) 'No privileged role assignments found.')
</body></html>
"@

$htmlPath = Join-Path $OutputPath 'EntraZeroTrustAudit.html'
Set-Content -Path $htmlPath -Value $html -Encoding UTF8

if ($DisconnectWhenDone) { Disconnect-MgGraph | Out-Null }

Write-Host ''
Write-Host "Audit complete. Reports written to: $OutputPath" -ForegroundColor Green
$summaryRows | Format-Table -AutoSize | Out-String | Write-Host
$findingsSorted | Format-Table -AutoSize -Wrap | Out-String | Write-Host
