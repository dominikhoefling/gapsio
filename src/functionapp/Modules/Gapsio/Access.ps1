# Gapsio Access (optional module, disabled by default): Microsoft Defender XDR unified RBAC
# - Roles and assignments from roleManagement/defender (unified RBAC): who holds which Defender role,
#   for which data sources (appScopeIds), through which path
# - Paths: direct, via group (transitive members), PIM for groups (eligible), access package that grants
#   such a group (requestable / assigned)
# - Usage: last sign-in to the Defender portal or last recorded action per person (Entra sign-in logs, carried
#   forward across runs) and last PIM-for-groups activation -> "has this role been used at all?"
# - Held versus used: per person and unified RBAC permission, whether the permission was used, provably not used,
#   or cannot be measured with the sources that were read (Get-GapsioPermissionCoverage)
# - Entra roles that bypass unified RBAC (Global/Security Administrator, Security Operator/Reader,
#   Global Reader) are reported separately, not mixed into the table
# States: Active, Eligible, Requestable

$script:GapsioUsers = @{}
$script:GapsioGroupMembers = @{}
$script:GapsioGroupNames = @{}
$script:GapsioMaxMembers = 10000
$script:GapsioDefenderPortalAppId = '80ccca67-54bd-44ab-8625-4b79c4dc7775'   # Microsoft 365 Security and Compliance Center (security.microsoft.com)
$script:GapsioEntraBypassRoles = @{
    '62e90394-69f5-4237-9190-012177145e10' = @{ name = 'Global Administrator'; level = 'High' }
    '194ae4cb-b126-40b2-bd5b-6091b380977d' = @{ name = 'Security Administrator'; level = 'High' }
    '5f2222b1-57c3-48ba-8ad5-d4759f1fde6f' = @{ name = 'Security Operator'; level = 'High' }
    '5d6b6bb7-de71-4623-b4af-96380a352509' = @{ name = 'Security Reader'; level = 'Low' }
    'f2ef992c-3afb-46b9-b7cf-a126ee74c451' = @{ name = 'Global Reader'; level = 'Low' }
}
# Highly privileged Entra roles (role template IDs from https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference).
# Only used to mark accounts as privileged in sign-in reality – the unified RBAC bypass above is separate.
$script:GapsioPrivilegedEntraRoles = [ordered]@{
    '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
    'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Privileged Role Administrator'
    '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' = 'Privileged Authentication Administrator'
    '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
    '5f2222b1-57c3-48ba-8ad5-d4759f1fde6f' = 'Security Operator'
    'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' = 'Conditional Access Administrator'
    '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' = 'Application Administrator'
    '158c047a-c907-4556-b7ef-446551a6b5f7' = 'Cloud Application Administrator'
    '29232cdf-9323-42fd-ade2-1d097af3e4de' = 'Exchange Administrator'
    'f28a1f50-f6e7-4571-818b-6a12f2af6b6c' = 'SharePoint Administrator'
    '3a2c62db-5318-420d-8d74-23affee5d9d5' = 'Intune Administrator'
    'fe930be7-5e62-47db-91af-98c3a49a38b1' = 'User Administrator'
    'c4e39bd9-1100-46d3-8c65-fb160da0071f' = 'Authentication Administrator'
    '8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2' = 'Hybrid Identity Administrator'
    '729827e3-9c14-49f7-bb1b-9608f156bbb8' = 'Helpdesk Administrator'
}
$script:GapsioDirectoryRoleAssignments = @{}
$script:GapsioXdrDataSources = @{
    'Mde' = 'Defender for Endpoint'; 'Mdo' = 'Defender for Office 365'; 'Mdi' = 'Defender for Identity'; 'Mda' = 'Defender for Cloud Apps'
    'Mdc' = 'Defender for Cloud'; 'Xdr' = 'Defender XDR'; 'Msem' = 'Exposure Management'; 'Mdvm' = 'Vulnerability Management'; 'Sentinel' = 'Microsoft Sentinel'
}
# Permissions whose misuse has direct impact (response, live response, file collection, settings, authorization).
$script:GapsioXdrHighImpact = 'securitydata/response/manage', 'liveresponse', 'filecollection/manage', 'configuration/authorization/manage', 'configuration/security/manage', 'configuration/systemsettings/manage', 'emailadvancedactions/manage', 'emailquarantine/manage'

# Unified RBAC permissions (https://learn.microsoft.com/defender-xdr/custom-permissions-details) and the data sources
# that can prove their use. 'match' is a regex on the lower-case resource action (microsoft.xdr/...); first match wins.
# 'requires' lists the usage sources that must all have been read successfully before "not used" may be claimed:
#   actions = MDE machine actions (feature Response), alerts = MDE alerts (feature Response), audit = unified audit log
#   (feature Audit). An empty list means no API shows its use – such a permission is reported as not measurable,
#   never as unused. 'read' permissions are judged by the Defender portal sign-in instead.
$script:GapsioXdrPermissionCatalog = @(
    @{ id = 'read'; name = 'Read access (view data, hunting)'; match = '/read$'; requires = @() }
    @{ id = 'alerts'; name = 'Alerts (manage)'; match = '/securitydata/alerts/manage$'; requires = @('actions', 'alerts') }
    @{ id = 'response'; name = 'Response (manage)'; match = '/securitydata/response/manage$'; requires = @('actions') }
    @{ id = 'lr-basic'; name = 'Basic live response (manage)'; match = 'liveresponse-basic'; requires = @('actions') }
    @{ id = 'lr-advanced'; name = 'Advanced live response (manage)'; match = 'liveresponse-advanced'; requires = @('actions') }
    @{ id = 'filecollection'; name = 'File collection (manage)'; match = 'filecollection'; requires = @() }
    @{ id = 'email-quarantine'; name = 'Email & collaboration quarantine (manage)'; match = 'emailquarantine'; requires = @() }
    @{ id = 'email-actions'; name = 'Email & collaboration advanced actions (manage)'; match = 'emailadvancedactions'; requires = @() }
    @{ id = 'authorization'; name = 'Authorization (manage)'; match = 'configuration/authorization/manage$'; requires = @('audit') }
    @{ id = 'detectiontuning'; name = 'Detection tuning (manage)'; match = 'detectiontuning'; requires = @('audit') }
    @{ id = 'coresettings'; name = 'Core security settings (manage)'; match = 'configuration/security/manage$'; requires = @('audit') }
    @{ id = 'systemsettings'; name = 'System settings (manage)'; match = 'configuration/systemsettings/manage$'; requires = @() }
    @{ id = 'posture'; name = 'Vulnerability management (manage)'; match = 'securityposture/posturemanagement/.+/manage$'; requires = @() }
)

function Resolve-GapsioXdrPermission {
    <#
    .SYNOPSIS
    Maps a unified RBAC resource action (microsoft.xdr/...) to its catalog permission. Unknown manage actions get their
    own entry (named after the action) without a usage source, so they are never reported as unused.
    #>
    param([string]$Action)
    $a = $Action.ToLowerInvariant()
    foreach ($p in $script:GapsioXdrPermissionCatalog) {
        if ($a -match $p.match) { return [pscustomobject]@{ id = $p.id; name = $p.name; requires = @($p.requires); highImpact = [bool]@($script:GapsioXdrHighImpact | Where-Object { $a -like "*$_*" }).Count } }
    }
    $short = $a -replace '^microsoft\.xdr/', ''
    [pscustomobject]@{ id = "other:$short"; name = $short; requires = @(); highImpact = [bool]@($script:GapsioXdrHighImpact | Where-Object { $a -like "*$_*" }).Count }
}

function ConvertTo-GapsioIsoUtc {
    # Any timestamp (string or DateTime, as it comes from Graph or from a stored snapshot) -> sortable ISO-8601 UTC string.
    param($Value)
    if ($null -eq $Value -or [string]$Value -eq '') { return $null }
    try { (ConvertTo-GapsioUtc $Value).ToString('o') } catch { $null }
}

function Reset-GapsioAccessCache {
    $script:GapsioUsers = @{}
    $script:GapsioGroupMembers = @{}
    $script:GapsioGroupNames = @{}
    $script:GapsioDirectoryRoleAssignments = @{}
    $script:GapsioMaxMembers = [int](Get-GapsioSetting -Name 'GAPSIO_MAX_GROUP_MEMBERS' -Default '10000')
}

function Get-GapsioDirectoryRoleAssignments {
    <#
    .SYNOPSIS
    Active Entra role assignments of one role (roleManagement/directory/roleAssignments, principal expanded), cached per
    run so the bypass table and the privileged set of sign-in reality read each role only once. Graph rejects
    'roleDefinitionId in (...)' with several IDs, so every role is a call of its own. Returns { ok; items }.
    #>
    param([Parameter(Mandatory)][string]$RoleId)
    if (-not $script:GapsioDirectoryRoleAssignments.ContainsKey($RoleId)) {
        $ctx = 'Entra role assignments (RoleManagement.Read.Directory)'
        $entry = [pscustomobject]@{ ok = $true; items = @() }
        try { $entry.items = @(Invoke-GapsioGraph -All -Path "roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$RoleId'&`$expand=principal" | Where-Object { $_ }) }
        catch { $entry.ok = $false; Add-GapsioWarning "${ctx}: $(Get-GapsioErrorText -Exception $_.Exception -Context $ctx)" }
        $script:GapsioDirectoryRoleAssignments[$RoleId] = $entry
    }
    $script:GapsioDirectoryRoleAssignments[$RoleId]
}

function Get-GapsioGroupNameCached {
    param([string]$GroupId)
    if (-not $GroupId) { return $null }
    if (-not $script:GapsioGroupNames.ContainsKey($GroupId)) {
        $name = $GroupId
        try { $g = Invoke-GapsioGraph -Path "groups/$GroupId`?`$select=id,displayName"; if ($g.displayName) { $name = $g.displayName } } catch { }
        $script:GapsioGroupNames[$GroupId] = $name
    }
    $script:GapsioGroupNames[$GroupId]
}

function Get-GapsioGroupUsers {
    <#
    .SYNOPSIS
    Transitive user members of a group (cached, limited by GAPSIO_MAX_GROUP_MEMBERS).
    #>
    param([string]$GroupId)
    if ($script:GapsioGroupMembers.ContainsKey($GroupId)) { return $script:GapsioGroupMembers[$GroupId] }
    $users = [System.Collections.Generic.List[object]]::new()
    $uri = "https://graph.microsoft.com/v1.0/groups/$GroupId/transitiveMembers/microsoft.graph.user?`$select=id,userPrincipalName,displayName,userType&`$top=999"
    try {
        while ($uri -and $users.Count -lt $script:GapsioMaxMembers) {
            $r = Invoke-GapsioGraph -Path $uri
            foreach ($u in @($r.value)) {
                if (-not $u) { continue }
                $users.Add($u)
                $script:GapsioUsers[[string]$u.id] = $u
            }
            $uri = Get-GapsioNextLink -Response $r
        }
        if ($uri) { Add-GapsioWarning "Group '$(Get-GapsioGroupNameCached $GroupId)': more than $($script:GapsioMaxMembers) members – list truncated (GAPSIO_MAX_GROUP_MEMBERS)." }
    }
    catch { Add-GapsioWarning "Members of group ${GroupId}: $($_.Exception.Message)" }
    $arr = $users.ToArray()
    $script:GapsioGroupMembers[$GroupId] = $arr
    $arr
}

function Resolve-GapsioPrincipalInfo {
    <#
    .SYNOPSIS
    Returns type and display information of a principal (user, group, service principal).
    #>
    param([string]$Id, $Expanded)
    if ($Expanded) {
        $t = [string](Get-GapsioProp $Expanded '@odata.type')
        $type = if ($t -match 'group') { 'group' } elseif ($t -match 'servicePrincipal') { 'servicePrincipal' } else { 'user' }
        if ($type -eq 'user') { $script:GapsioUsers[$Id] = $Expanded }
        if ($type -eq 'group') { $script:GapsioGroupNames[$Id] = [string](Get-GapsioProp $Expanded 'displayName') }
        return [pscustomobject]@{ id = $Id; type = $type; upn = [string](Get-GapsioProp $Expanded 'userPrincipalName'); displayName = [string](Get-GapsioProp $Expanded 'displayName') }
    }
    if ($script:GapsioUsers.ContainsKey($Id)) {
        $u = $script:GapsioUsers[$Id]
        return [pscustomobject]@{ id = $Id; type = 'user'; upn = [string]$u.userPrincipalName; displayName = [string]$u.displayName }
    }
    if ($script:GapsioGroupNames.ContainsKey($Id)) { return [pscustomobject]@{ id = $Id; type = 'group'; upn = $null; displayName = $script:GapsioGroupNames[$Id] } }
    try {
        $o = Invoke-GapsioGraph -Path "directoryObjects/$Id"
        return Resolve-GapsioPrincipalInfo -Id $Id -Expanded $o
    }
    catch { return [pscustomobject]@{ id = $Id; type = 'unknown'; upn = $null; displayName = $Id } }
}

function Resolve-GapsioPrincipalBatch {
    <#
    .SYNOPSIS
    Resolves many principal IDs at once (directoryObjects/getByIds, 1000 per call) into the caches.
    #>
    param([string[]]$Ids)
    $todo = @($Ids | Where-Object { $_ -and -not $script:GapsioUsers.ContainsKey($_) -and -not $script:GapsioGroupNames.ContainsKey($_) } | Sort-Object -Unique)
    for ($i = 0; $i -lt $todo.Count; $i += 1000) {
        $chunk = @($todo[$i..([Math]::Min($i + 999, $todo.Count - 1))])
        try {
            $r = Invoke-GapsioGraph -Method 'POST' -Path 'directoryObjects/getByIds' -Body @{ ids = $chunk; types = @('user', 'group', 'servicePrincipal') }
            foreach ($o in @(Get-GapsioProp $r 'value')) { if ($o) { Resolve-GapsioPrincipalInfo -Id ([string]$o.id) -Expanded $o | Out-Null } }
        }
        catch { Add-GapsioWarning "Resolve principals: $($_.Exception.Message)" }
    }
}

function Get-GapsioXdrScope {
    <#
    .SYNOPSIS
    Translates the appScopeIds / directoryScopeIds of a Defender role assignment into text.
    "/" = all data sources; "Mde" etc. = one data source; "/UserGroupId/…" = Defender for Identity scope.
    Device-group scoping for Defender for Endpoint is configured on the device groups page and is not part
    of the assignment object (no public API) – it is therefore not shown here.
    #>
    param([object[]]$AppScopeIds, [object[]]$DirectoryScopeIds)
    $ids = @(@($AppScopeIds) + @($DirectoryScopeIds) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    if (-not $ids.Count -or ($ids -contains '/')) { return [pscustomobject]@{ text = 'All data sources'; all = $true; dataSources = @('All') } }
    $parts = [System.Collections.Generic.List[string]]::new(); $ds = [System.Collections.Generic.List[string]]::new()
    foreach ($s in $ids) {
        if ($script:GapsioXdrDataSources.ContainsKey($s)) { $parts.Add($script:GapsioXdrDataSources[$s]); $ds.Add($s) }
        elseif ($s -match '^/UserGroupId/(.+)$') { $parts.Add("Identity scope $($Matches[1])") }
        elseif ($s -match '^/DeviceGroupId/(.+)$') { $parts.Add("Device group $($Matches[1])") }
        elseif ($s -match '^/(subscriptions|resourceGroups)/') { $parts.Add("Cloud scope $s") }
        else { $parts.Add($s) }
    }
    [pscustomobject]@{ text = ($parts -join ', '); all = $false; dataSources = @($ds) }
}

function Get-GapsioDefenderPortalUsage {
    <#
    .SYNOPSIS
    Last sign-in to the Defender portal per user ID (Entra sign-in logs, interactive, up to 30 days).
    #>
    param([int]$Days = 30)
    $since = [DateTime]::UtcNow.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $usage = @{}
    $rows = Invoke-GapsioGraphSafe -All -Context 'Defender portal sign-ins (AuditLog.Read.All)' `
        -Path "auditLogs/signIns?`$filter=appId eq '$($script:GapsioDefenderPortalAppId)' and createdDateTime ge $since and status/errorCode eq 0&`$select=userId,createdDateTime&`$top=999"
    foreach ($r in @($rows)) {
        if (-not $r -or -not $r.userId) { continue }
        $id = [string]$r.userId; $at = ConvertTo-GapsioIsoUtc $r.createdDateTime
        if ($at -and (-not $usage.ContainsKey($id) -or [string]::CompareOrdinal($at, $usage[$id]) -gt 0)) { $usage[$id] = $at }
    }
    $usage
}

function Get-GapsioPimGroupActivations {
    <#
    .SYNOPSIS
    Last self-activation per principal for a PIM-enabled group (assignment schedule requests, ~30 days).
    #>
    param([string]$GroupId)
    $out = @{}
    $reqs = Invoke-GapsioGraphSafe -All -Context "PIM for groups activations '$(Get-GapsioGroupNameCached $GroupId)'" `
        -Path "identityGovernance/privilegedAccess/group/assignmentScheduleRequests?`$filter=groupId eq '$GroupId'"
    foreach ($r in @($reqs)) {
        if (-not $r -or [string]$r.action -notmatch 'selfActivate' -or [string]$r.accessId -ne 'member') { continue }
        $id = [string]$r.principalId; $at = ConvertTo-GapsioIsoUtc $r.createdDateTime
        if ($at -and (-not $out.ContainsKey($id) -or [string]::CompareOrdinal($at, $out[$id]) -gt 0)) { $out[$id] = $at }
    }
    $out
}

function New-GapsioEntitlement {
    param(
        [string]$PrincipalId, [string]$PrincipalType, [string]$Upn, [string]$DisplayName,
        [string]$RoleId, [string]$Role, $Privileged, [string[]]$PermissionGroups,
        [string]$State, [string]$Via, [string]$Assignment, $Scope, [string]$End, [string]$AccessPackageId
    )
    $key = Get-GapsioHash "ent|$PrincipalId|$RoleId|$State|$Via|$($Scope.text)"
    [pscustomobject]@{
        key              = $key
        fp               = Get-GapsioHash "$End|$Assignment"
        label            = "$($DisplayName): $Role ($State, $Via)"
        state            = $State
        principalId      = $PrincipalId
        principalType    = $PrincipalType
        upn              = $Upn
        displayName      = $DisplayName
        roleId           = $RoleId
        role             = $Role
        privileged       = $Privileged
        permissionGroups = @($PermissionGroups)
        via              = $Via
        assignment       = $Assignment
        scope            = $Scope.text
        allDataSources   = [bool]$Scope.all
        dataSources      = @($Scope.dataSources)
        end              = $End
        accessPackageId  = $AccessPackageId
        lastUsed         = $null
        lastActivated    = $null
        usage            = 'Unknown'
    }
}

function Get-GapsioAccessFindings {
    param([object[]]$Entitlements, [object[]]$Bypass, [int]$UnusedDays)
    $f = [System.Collections.Generic.List[object]]::new()
    $T = { param($en, $de) New-GapsioText -En $en -De $de }
    $names = { param($rows) ((@($rows) | ForEach-Object { if ($_.upn) { $_.upn } else { $_.displayName } } | Sort-Object -Unique | Select-Object -First 12) -join ', ') + $(if (@($rows | Select-Object -ExpandProperty principalId -Unique).Count -gt 12) { ', …' } else { '' }) }

    # 1) Active, high-impact permission, portal never used in the observation window
    $unused = @($Entitlements | Where-Object { $_.state -eq 'Active' -and $_.privileged -eq $true -and $_.usage -eq 'Unused' -and $_.principalType -eq 'user' })
    foreach ($g in @($unused | Group-Object principalId)) {
        $e = $g.Group[0]; $roles = @($g.Group | ForEach-Object { $_.role } | Sort-Object -Unique) -join ', '
        $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'LeastPrivilege' -Title (& $T "Standing Defender permission never used: $($e.displayName)" "Dauerhafte Defender-Berechtigung nie genutzt: $($e.displayName)") `
                    -Detail (& $T "$($e.upn) holds '$roles' with response or configuration permissions permanently, but has not signed in to the Defender portal for at least $UnusedDays days$(if ($e.lastUsed) { " (last: $($e.lastUsed.Substring(0,10)))" } else { ' (no sign-in observed)' }). The permission is a liability without a benefit." `
                        "$($e.upn) hat '$roles' mit Response- oder Konfigurationsrechten dauerhaft, hat sich aber seit mindestens $UnusedDays Tagen nicht am Defender-Portal angemeldet$(if ($e.lastUsed) { " (zuletzt: $($e.lastUsed.Substring(0,10)))" } else { ' (keine Anmeldung beobachtet)' }). Die Berechtigung ist ein Risiko ohne Nutzen.") `
                    -Recommendation (& $T 'Remove the assignment, or move the person into a PIM-enabled group so the role has to be activated when actually needed.' 'Zuweisung entfernen oder die Person in eine PIM-fähige Gruppe verschieben, damit die Rolle bei Bedarf aktiviert werden muss.') -Subject "acc|unused|$($e.principalId)"))
    }

    # 2) Eligible via PIM for groups but never activated
    $idle = @($Entitlements | Where-Object { $_.state -eq 'Eligible' -and $_.privileged -eq $true -and $_.usage -eq 'Unused' -and -not $_.lastActivated })
    foreach ($g in @($idle | Group-Object principalId)) {
        $e = $g.Group[0]
        $f.Add((New-GapsioFinding -Severity 'Low' -Category 'LeastPrivilege' -Title (& $T "Eligible Defender role never activated: $($e.displayName)" "Eligible Defender-Rolle nie aktiviert: $($e.displayName)") `
                    -Detail (& $T "$($e.upn) is eligible for '$($e.role)' through '$($e.via)' but has neither activated it nor used the Defender portal in the last $UnusedDays days." "$($e.upn) ist über '$($e.via)' für '$($e.role)' eligible, hat die Rolle aber in den letzten $UnusedDays Tagen weder aktiviert noch das Defender-Portal genutzt.") `
                    -Recommendation (& $T 'Confirm with the person or their manager whether the eligibility is still needed; remove it otherwise.' 'Mit der Person bzw. der Führungskraft klären, ob die Eligibility noch gebraucht wird; sonst entfernen.') -Subject "acc|idle|$($e.principalId)"))
    }

    # 3) Entra roles that bypass unified RBAC
    $high = @($Bypass | Where-Object { $_.level -eq 'High' }); $low = @($Bypass | Where-Object { $_.level -ne 'High' })
    if ($high.Count) {
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'LeastPrivilege' -Title (& $T "$(@($high | Select-Object -ExpandProperty principalId -Unique).Count) person(s) with full Defender access through Entra roles" "$(@($high | Select-Object -ExpandProperty principalId -Unique).Count) Person(en) mit vollem Defender-Zugriff über Entra-Rollen") `
                    -Detail (& $T "Global Administrator, Security Administrator and Security Operator keep full access to the Defender portal even when unified RBAC is active – outside every scoped role: $(& $names $high). These accounts are not visible in the unified RBAC role list." "Global Administrator, Security Administrator und Security Operator behalten auch bei aktivem Unified RBAC vollen Zugriff auf das Defender-Portal – außerhalb jeder gescopten Rolle: $(& $names $high). Diese Konten sind in der Unified-RBAC-Rollenliste nicht sichtbar.") `
                    -Recommendation (& $T 'Keep these Entra roles PIM-eligible only and give day-to-day SOC work a scoped unified RBAC role instead.' 'Diese Entra-Rollen nur PIM-eligible halten und die tägliche SOC-Arbeit über eine gescopte Unified-RBAC-Rolle abbilden.') -Subject 'acc|bypass-high' -StableKey))
    }
    if ($low.Count) {
        $f.Add((New-GapsioFinding -Severity 'Low' -Category 'LeastPrivilege' -Title (& $T "$(@($low | Select-Object -ExpandProperty principalId -Unique).Count) person(s) read all Defender data through Entra reader roles" "$(@($low | Select-Object -ExpandProperty principalId -Unique).Count) Person(en) lesen alle Defender-Daten über Entra-Leserollen") `
                    -Detail (& $T "Security Reader and Global Reader grant read access to all Defender data sources, unscoped: $(& $names $low)." "Security Reader und Global Reader gewähren ungescopten Lesezugriff auf alle Defender-Datenquellen: $(& $names $low).") `
                    -Recommendation (& $T 'Replace them with a unified RBAC read-only role limited to the data sources the person needs.' 'Durch eine Unified-RBAC-Leserolle ersetzen, die auf die benötigten Datenquellen begrenzt ist.') -Subject 'acc|bypass-low' -StableKey))
    }

    # 4) Standing (non-PIM) high-impact access across all data sources
    $standing = @($Entitlements | Where-Object { $_.state -eq 'Active' -and $_.privileged -eq $true -and $_.allDataSources -and $_.principalType -eq 'user' })
    $standingUsers = @($standing | Select-Object -ExpandProperty principalId -Unique)
    if ($standingUsers.Count -ge 3) {
        $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'LeastPrivilege' -Title (& $T "$($standingUsers.Count) person(s) with permanent response permissions on all data sources" "$($standingUsers.Count) Person(en) mit dauerhaften Response-Rechten auf allen Datenquellen") `
                    -Detail (& $T "Roles with response, live response or configuration permissions are permanently active for $($standingUsers.Count) people and not limited to a data source: $(& $names $standing). Every one of these accounts can isolate devices, collect files or change settings at any time." "Rollen mit Response-, Live-Response- oder Konfigurationsrechten sind für $($standingUsers.Count) Personen dauerhaft aktiv und nicht auf eine Datenquelle begrenzt: $(& $names $standing). Jedes dieser Konten kann jederzeit Geräte isolieren, Dateien einsammeln oder Einstellungen ändern.") `
                    -Recommendation (& $T 'Assign these roles to PIM-enabled groups (eligible, time-bound, with justification) and split by data source where teams are separate.' 'Diese Rollen über PIM-fähige Gruppen vergeben (eligible, zeitlich begrenzt, mit Begründung) und nach Datenquelle trennen, wo Teams getrennt sind.') -Subject 'acc|standing' -StableKey))
    }

    # 5) Assignments to individual users instead of groups
    $direct = @($Entitlements | Where-Object { $_.state -eq 'Active' -and $_.via -eq 'direct' -and $_.principalType -eq 'user' })
    if ($direct.Count) {
        $f.Add((New-GapsioFinding -Severity 'Low' -Category 'LeastPrivilege' -Title (& $T "$($direct.Count) Defender role assignment(s) to individual users" "$($direct.Count) Defender-Rollenzuweisung(en) an einzelne Benutzer") `
                    -Detail (& $T "Unified RBAC assignments are made directly to users rather than groups: $(& $names $direct). Individual assignments bypass access reviews and PIM, and are forgotten when people change teams." "Unified-RBAC-Zuweisungen erfolgen direkt an Benutzer statt an Gruppen: $(& $names $direct). Einzelzuweisungen umgehen Access Reviews und PIM und werden bei Teamwechseln vergessen.") `
                    -Recommendation (& $T 'Assign roles to groups (ideally PIM-enabled) and put the groups under an access review.' 'Rollen an Gruppen (idealerweise PIM-fähig) vergeben und die Gruppen in einen Access Review nehmen.') -Subject 'acc|direct' -StableKey))
    }
    @($f)
}

#region API apps with Defender permissions, access reviews, PIM activation rules
# Resources whose application permissions reach Defender: MDE API (WindowsDefenderATP), Defender XDR API (Microsoft Threat
# Protection) and the Defender-related part of Microsoft Graph.
$script:GapsioApiResources = @(
    @{ appId = 'fc780465-2017-40d4-a0c5-307022471b92'; name = 'Defender for Endpoint API'; filter = $null }
    @{ appId = '8ee8fdad-f234-4243-8f3b-15c294843740'; name = 'Defender XDR API'; filter = $null }
    @{ appId = '00000003-0000-0000-c000-000000000000'; name = 'Microsoft Graph'; filter = '^(Security|ThreatHunting|ThreatIndicators|ThreatIntelligence|ThreatSubmission|CustomDetection|RoleManagement\.(Read|ReadWrite)\.Defender)' }
)
# Application permissions with direct impact on devices or detections
$script:GapsioApiHighImpact = 'Offboard|LiveResponse|Isolate|RestrictExecution|StopAndQuarantine|CollectForensics|Library\.Manage|Machine\.Scan|ReadWrite|SecurityActions'
$script:GapsioMicrosoftTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47', '33e01921-4d64-4f8c-a055-5bdaffd5e33d')

function Get-GapsioApiApps {
    <#
    .SYNOPSIS
    Service principals holding application permissions on the Defender APIs (appRoleAssignedTo of the resource service
    principals), with credential type and lifetime and the owners of the app registration (Directory.Read.All).
    #>
    $tenant = [string](Get-GapsioSetting -Name 'GAPSIO_TENANT_ID')
    $byClient = @{}
    foreach ($res in $script:GapsioApiResources) {
        $sp = Invoke-GapsioGraphSafe -Path "servicePrincipals(appId='$($res.appId)')?`$select=id,appId,displayName,appRoles" -Context "Service principal $($res.name)"
        if (-not $sp) { continue }
        $roleName = @{}; foreach ($r in @($sp.appRoles)) { if ($r) { $roleName[[string]$r.id] = [string]$r.value } }
        $assign = Invoke-GapsioGraphSafe -All -Path "servicePrincipals/$($sp.id)/appRoleAssignedTo?`$top=999" -Context "App role assignments $($res.name)"
        foreach ($a in @($assign)) {
            if (-not $a -or [string]$a.principalType -ne 'ServicePrincipal') { continue }
            $v = $roleName[[string]$a.appRoleId]
            if (-not $v) { continue }
            if ($res.filter -and $v -notmatch $res.filter) { continue }
            $cid = [string]$a.principalId
            if (-not $byClient.ContainsKey($cid)) { $byClient[$cid] = [ordered]@{ id = $cid; displayName = [string]$a.principalDisplayName; permissions = [System.Collections.Generic.List[string]]::new() } }
            $byClient[$cid].permissions.Add("$($res.name): $v")
        }
    }
    $now = [DateTime]::UtcNow
    $out = foreach ($c in $byClient.Values) {
        $sp = Invoke-GapsioGraphSafe -Path "servicePrincipals/$($c.id)?`$select=id,appId,displayName,appOwnerOrganizationId,accountEnabled" -Context "Service principal $($c.displayName)"
        $owner = [string](Get-GapsioProp $sp 'appOwnerOrganizationId')
        $internal = $owner -and $owner -eq $tenant
        $microsoft = $owner -in $script:GapsioMicrosoftTenants
        $secrets = 0; $certs = 0; $longest = $null; $expired = 0; $owners = @()
        if ($internal) {
            $app = Invoke-GapsioGraphSafe -Path "applications(appId='$([string](Get-GapsioProp $sp 'appId'))')?`$select=id,displayName,passwordCredentials,keyCredentials" -Context "App registration $($c.displayName)"
            if ($app) {
                foreach ($pc in @($app.passwordCredentials)) { if ($pc) { $secrets++ } }
                foreach ($kc in @($app.keyCredentials)) { if ($kc) { $certs++ } }
                foreach ($cr in @(@($app.passwordCredentials) + @($app.keyCredentials))) {
                    if (-not $cr) { continue }
                    try {
                        $end = ConvertTo-GapsioUtc ([string]$cr.endDateTime); $start = ConvertTo-GapsioUtc ([string]$cr.startDateTime)
                        if ($end -lt $now) { $expired++; continue }
                        $days = [int]($end - $start).TotalDays; if ($null -eq $longest -or $days -gt $longest) { $longest = $days }
                    }
                    catch { }
                }
                $o = Invoke-GapsioGraphSafe -All -Path "applications/$($app.id)/owners?`$select=id,displayName,userPrincipalName" -Context "Owners of $($c.displayName)"
                $owners = @(@($o) | Where-Object { $_ } | ForEach-Object { if ($_.userPrincipalName) { [string]$_.userPrincipalName } else { [string]$_.displayName } })
            }
        }
        $perms = @($c.permissions | Sort-Object -Unique)
        $high = @($perms | Where-Object { ($_ -split ': ', 2)[1] -match $script:GapsioApiHighImpact })
        [pscustomobject]@{
            key = Get-GapsioHash "api|$($c.id)"; fp = Get-GapsioHash "$($perms -join ';')|$secrets|$certs|$($owners -join ';')"
            label = "API app $($c.displayName)"; state = $(if ($high.Count) { 'HighImpact' } else { 'ReadOnly' })
            servicePrincipalId = $c.id; appId = [string](Get-GapsioProp $sp 'appId'); displayName = $c.displayName
            origin = $(if ($internal) { 'Tenant' } elseif ($microsoft) { 'Microsoft' } else { 'External' })
            enabled = [bool](Get-GapsioProp $sp 'accountEnabled'); permissions = $perms; highImpact = $high
            secrets = $secrets; certificates = $certs; expiredCredentials = $expired; longestCredentialDays = $longest; owners = $owners
        }
    }
    @($out | Sort-Object { -@($_.highImpact).Count }, displayName)
}

function Get-GapsioAccessReviewCoverage {
    <#
    .SYNOPSIS
    Which Defender-relevant groups and Entra roles are under an access review (AccessReview.Read.All).
    Returns $null when the definitions cannot be read.
    #>
    $defs = $null
    try { $defs = @(Invoke-GapsioGraph -All -Path 'identityGovernance/accessReviews/definitions?$select=id,displayName,status,scope,instanceEnumerationScope') }
    catch { Add-GapsioWarning "Access review definitions (AccessReview.Read.All): $(Get-GapsioErrorText -Exception $_.Exception -Context 'access reviews')"; return $null }
    $active = @(@($defs) | Where-Object { $_ -and [string]$_.status -notin 'Completed', 'Deleted' })
    [pscustomobject]@{ count = $active.Count; text = ((@($active | ForEach-Object { ($_ | ConvertTo-Json -Depth 12 -Compress) })) -join "`n").ToLowerInvariant() }
}

function Get-GapsioPimGroupRules {
    <#
    .SYNOPSIS
    PIM for Groups activation rules (member role) of a group: MFA / authentication context, justification, approval,
    maximum duration (RoleManagementPolicy.Read.AzureADGroup). $null when the group is not managed by PIM.
    #>
    param([string]$GroupId)
    $a = Invoke-GapsioGraphSafe -Path "policies/roleManagementPolicyAssignments?`$filter=scopeId eq '$GroupId' and scopeType eq 'Group' and roleDefinitionId eq 'member'&`$expand=policy(`$expand=rules)" -Context "PIM policy for group $GroupId (RoleManagementPolicy.Read.AzureADGroup)"
    $pol = @(Get-GapsioProp $a 'value')[0]
    if (-not $pol) { return $null }
    $rules = @(Get-GapsioProp (Get-GapsioProp $pol 'policy') 'rules')
    $r = { param($id) $rules | Where-Object { [string]$_.id -eq $id } | Select-Object -First 1 }
    $en = & $r 'Enablement_EndUser_Assignment'; $ap = & $r 'Approval_EndUser_Assignment'; $ex = & $r 'Expiration_EndUser_Assignment'; $ac = & $r 'AuthenticationContext_EndUser_Assignment'
    $enabled = @(Get-GapsioProp $en 'enabledRules' | ForEach-Object { [string]$_ })
    $hours = $null
    $dur = [string](Get-GapsioProp $ex 'maximumDuration'); if ($dur) { try { $hours = [System.Xml.XmlConvert]::ToTimeSpan($dur).TotalHours } catch { } }
    [pscustomobject]@{
        mfa = ($enabled -contains 'MultiFactorAuthentication') -or [bool](Get-GapsioProp $ac 'isEnabled')
        justification = $enabled -contains 'Justification'
        approval = [bool](Get-GapsioProp (Get-GapsioProp $ap 'setting') 'isApprovalRequired')
        maxHours = $hours
    }
}

function Get-GapsioPlatformAccessFindings {
    <#
    .SYNOPSIS
    Findings for programmatic access (API apps) and identity governance around the Defender role groups.
    #>
    param([object[]]$ApiApps, $Reviews, [hashtable]$GroupGrants, [hashtable]$PimRules)
    $f = [System.Collections.Generic.List[object]]::new()
    $T = { param($en, $de) New-GapsioText -En $en -De $de }
    foreach ($a in @($ApiApps | Where-Object { $_ -and @($_.highImpact).Count -and $_.enabled })) {
        $weak = [System.Collections.Generic.List[object]]::new()
        if ($a.secrets -gt 0) { $weak.Add(@("$($a.secrets) client secret(s)", "$($a.secrets) Client Secret(s)")) }
        if ($a.longestCredentialDays -gt 730) { $weak.Add(@("a credential valid for $([int]($a.longestCredentialDays / 365)) years", "ein Anmeldeinformationen-Gültigkeitszeitraum von $([int]($a.longestCredentialDays / 365)) Jahren")) }
        if ($a.origin -eq 'Tenant' -and @($a.owners).Count -eq 0) { $weak.Add(@('no owner', 'kein Besitzer')) }
        if ($a.origin -eq 'External') { $weak.Add(@('registered in another tenant', 'in einem anderen Mandanten registriert')) }
        $sev = if ($weak.Count) { 'High' } else { 'Medium' }
        $wEn = if ($weak.Count) { " Weak points: $((@($weak | ForEach-Object { $_[0] })) -join ', ')." } else { '' }
        $wDe = if ($weak.Count) { " Schwachstellen: $((@($weak | ForEach-Object { $_[1] })) -join ', ')." } else { '' }
        $f.Add((New-GapsioFinding -Severity $sev -Category 'Platform' -Title (& $T "API app with Defender write permissions: $($a.displayName)" "API-App mit Defender-Schreibrechten: $($a.displayName)") `
                    -Detail (& $T "The $($a.origin.ToLowerInvariant()) app '$($a.displayName)' holds application permissions that act on devices or detections without a user: $((@($a.highImpact)) -join ', ').$wEn Owners: $(if (@($a.owners).Count) { @($a.owners) -join ', ' } else { '–' }). Application permissions bypass Conditional Access, PIM and unified RBAC scoping." "Die App '$($a.displayName)' ($($a.origin)) hält Anwendungsberechtigungen, die ohne Benutzer auf Geräte oder Erkennungen wirken: $((@($a.highImpact)) -join ', ').$wDe Besitzer: $(if (@($a.owners).Count) { @($a.owners) -join ', ' } else { '–' }). Anwendungsberechtigungen umgehen Conditional Access, PIM und das Scoping von Unified RBAC.") `
                    -Recommendation (& $T 'Confirm the integration is still needed and reduce it to the permissions it uses; replace client secrets with certificates or a managed identity, keep credentials short-lived and give the app a responsible owner.' 'Prüfen, ob die Integration noch gebraucht wird, und auf die genutzten Berechtigungen reduzieren; Client Secrets durch Zertifikate oder eine Managed Identity ersetzen, Anmeldeinformationen kurzlebig halten und der App einen verantwortlichen Besitzer geben.') -Subject "api|$($a.servicePrincipalId)"))
    }
    $secretApps = @($ApiApps | Where-Object { $_ -and $_.secrets -gt 0 -and @($_.highImpact).Count -eq 0 })
    if ($secretApps.Count) {
        $f.Add((New-GapsioFinding -Severity 'Low' -Category 'Platform' -Title (& $T "$($secretApps.Count) app(s) read Defender data with a client secret" "$($secretApps.Count) App(s) lesen Defender-Daten mit Client Secret") `
                    -Detail (& $T "Read-only integrations that authenticate with a shared secret: $((@($secretApps | Sort-Object displayName | Select-Object -First 10 | ForEach-Object displayName)) -join ', '). A leaked secret exposes alerts, devices and hunting data to anyone." "Nur-Lese-Integrationen, die sich mit einem geteilten Secret anmelden: $((@($secretApps | Sort-Object displayName | Select-Object -First 10 | ForEach-Object displayName)) -join ', '). Ein abgeflossenes Secret legt Alerts, Geräte und Hunting-Daten für jeden offen.") `
                    -Recommendation (& $T 'Switch to certificate credentials or managed identities and rotate the remaining secrets.' 'Auf Zertifikate oder Managed Identities umstellen und verbleibende Secrets rotieren.') -Subject 'api|secrets' -StableKey))
    }

    if ($Reviews -and $GroupGrants.Count) {
        $unreviewed = @(foreach ($gid in @($GroupGrants.Keys)) {
                if ($Reviews.text -notmatch [regex]::Escape(([string]$gid).ToLowerInvariant())) {
                    [pscustomobject]@{ id = $gid; name = (Get-GapsioGroupNameCached $gid); privileged = [bool]@($GroupGrants[$gid] | Where-Object { $_.privileged }).Count }
                }
            })
        if ($unreviewed.Count) {
            $priv = @($unreviewed | Where-Object { $_.privileged })
            $f.Add((New-GapsioFinding -Severity $(if ($priv.Count) { 'Medium' } else { 'Low' }) -Category 'LeastPrivilege' -Title (& $T "$($unreviewed.Count) Defender role group(s) without an access review" "$($unreviewed.Count) Defender-Rollengruppe(n) ohne Access Review") `
                        -Detail (& $T "These groups grant unified RBAC roles but no active access review covers them: $((@($unreviewed | Sort-Object name | Select-Object -First 12 | ForEach-Object name)) -join ', ')$(if ($priv.Count) { " – $($priv.Count) of them grant response, live response or settings permissions" }). Membership that is never re-attested only grows." "Diese Gruppen vergeben Unified-RBAC-Rollen, aber kein aktiver Access Review deckt sie ab: $((@($unreviewed | Sort-Object name | Select-Object -First 12 | ForEach-Object name)) -join ', ')$(if ($priv.Count) { " – $($priv.Count) davon vergeben Response-, Live-Response- oder Einstellungsrechte" }). Mitgliedschaften, die nie neu bestätigt werden, wachsen nur.") `
                        -Recommendation (& $T 'Create a recurring access review (quarterly for privileged groups) with automatic removal when reviewers do not respond.' 'Einen wiederkehrenden Access Review anlegen (quartalsweise für privilegierte Gruppen) mit automatischer Entfernung, wenn Prüfer nicht antworten.') -Subject 'acc|noreview' -StableKey))
        }
    }

    foreach ($gid in @($PimRules.Keys)) {
        $r = $PimRules[$gid]; if (-not $r) { continue }
        $privileged = [bool]@($GroupGrants[$gid] | Where-Object { $_.privileged }).Count
        if (-not $privileged) { continue }
        $gaps = [System.Collections.Generic.List[object]]::new()
        if (-not $r.mfa) { $gaps.Add(@('no MFA or authentication context on activation', 'keine MFA bzw. kein Authentifizierungskontext bei Aktivierung')) }
        if (-not $r.justification) { $gaps.Add(@('no justification required', 'keine Begründung erforderlich')) }
        if ($r.maxHours -gt 8) { $gaps.Add(@("activation lasts up to $($r.maxHours) hours", "Aktivierung bis zu $($r.maxHours) Stunden")) }
        if (-not $gaps.Count) { continue }
        $name = Get-GapsioGroupNameCached $gid
        $f.Add((New-GapsioFinding -Severity $(if (-not $r.mfa) { 'Medium' } else { 'Low' }) -Category 'LeastPrivilege' -Title (& $T "Weak PIM activation for Defender group: $name" "Schwache PIM-Aktivierung für Defender-Gruppe: $name") `
                    -Detail (& $T "The group grants privileged Defender permissions through PIM for Groups, but activation has gaps: $((@($gaps | ForEach-Object { $_[0] })) -join ', ')$(if (-not $r.approval) { '; no approval' })." "Die Gruppe vergibt privilegierte Defender-Rechte über PIM for Groups, die Aktivierung hat aber Lücken: $((@($gaps | ForEach-Object { $_[1] })) -join ', ')$(if (-not $r.approval) { '; keine Genehmigung' }).") `
                    -Recommendation (& $T 'Require MFA (ideally an authentication context with phishing-resistant MFA) and a justification on activation, limit the duration to a working shift, and add approval for live response.' 'Bei Aktivierung MFA (idealerweise Authentifizierungskontext mit phishing-resistenter MFA) und Begründung verlangen, die Dauer auf eine Schicht begrenzen und für Live Response eine Genehmigung einführen.') -Subject "acc|pim|$gid"))
    }
    @($f.ToArray())
}
#endregion

#region Purview audit (unified audit log) for Defender for Endpoint – optional feature "audit"
function Get-GapsioDefenderAuditFacts {
    <#
    .SYNOPSIS
    Feature "audit" (AuditLogsQuery.Read.All): Defender for Endpoint portal activity from the unified audit log
    (record type mdatpAudit) via the Graph audit log query API. Queries run asynchronously: each run reads the query
    started by the previous run and starts the next one, so a run never waits for Purview.
    #>
    param($Previous)
    if (-not (Test-GapsioFeature -Name 'audit')) { return $null }
    $records = $null; $queryAt = $null; $readFailed = $false
    $prevId = [string](Get-GapsioProp (Get-GapsioProp $Previous 'auditQuery') 'id')
    if ($prevId) {
        $q = Invoke-GapsioGraphSafe -Beta -Path "security/auditLog/queries/$prevId" -Context 'Audit log query status (AuditLogsQuery.Read.All)'
        if ([string](Get-GapsioProp $q 'status') -eq 'succeeded') {
            # Not Invoke-GapsioGraphSafe: its $null on failure would look like "query finished, no records" and turn
            # every audit-backed permission into "not used".
            try {
                $records = @(Invoke-GapsioGraph -Beta -All -Path "security/auditLog/queries/$prevId/records")
                $queryAt = [string](Get-GapsioProp (Get-GapsioProp $Previous 'auditQuery') 'createdAt')
            }
            catch { $readFailed = $true; Add-GapsioWarning "Audit log records (AuditLogsQuery.Read.All): $(Get-GapsioErrorText -Exception $_.Exception -Context 'audit')" }
        }
        elseif ($q -and [string](Get-GapsioProp $q 'status') -in 'notStarted', 'running') {
            return [pscustomobject]@{ query = (Get-GapsioProp $Previous 'auditQuery'); records = $null; summary = (Get-GapsioProp $Previous 'auditSummary'); state = 'running' }
        }
    }
    $now = [DateTime]::UtcNow
    $body = @{ displayName = "Gapsio Defender audit $($now.ToString('yyyy-MM-dd'))"; filterStartDateTime = $now.AddDays(-30).ToString('o'); filterEndDateTime = $now.ToString('o'); recordTypeFilters = @('mdatpAudit') }
    $new = $null
    try { $new = Invoke-GapsioGraph -Beta -Path 'security/auditLog/queries' -Method POST -Body $body } catch { Add-GapsioWarning "Audit log query (AuditLogsQuery.Read.All): $(Get-GapsioErrorText -Exception $_.Exception -Context 'audit')" }
    $summary = $null
    if ($null -ne $records) {
        $rows = @(foreach ($r in $records) {
                if (-not $r) { continue }
                $op = [string](Get-GapsioProp $r 'operation')
                $kind = switch -Regex ($op.ToLowerInvariant()) { 'offboard' { 'Offboarding'; break } 'onboard' { 'Onboarding'; break } 'live ?response' { 'LiveResponse'; break } 'advancedfeature|setting|tamper|indicator|exclusion|rule' { 'Settings'; break } default { $null } }
                if ($kind) { [pscustomobject]@{ kind = $kind; operation = $op; user = [string](Get-GapsioProp $r 'userPrincipalName'); at = [string](Get-GapsioProp $r 'createdDateTime') } }
            })
        $summary = [pscustomobject]@{ since = $queryAt; total = @($records).Count; events = @($rows | Sort-Object at -Descending | Select-Object -First 200) }
    }
    elseif ($Previous) { $summary = Get-GapsioProp $Previous 'auditSummary' }
    # state: ok = records of a finished query were read; started = only a new query was started (first run or the previous
    # query was lost) – results arrive with the next run; failed = no records and no query could be started.
    $state = if ($null -ne $records) { 'ok' } elseif ($new -and -not $readFailed) { 'started' } else { 'failed' }
    [pscustomobject]@{ query = $(if ($new) { [pscustomobject]@{ id = [string]$new.id; createdAt = $now.ToString('o') } } else { $null }); records = $records; summary = $summary; state = $state }
}

function Get-GapsioDefenderAuditFindings {
    param($Audit)
    $f = [System.Collections.Generic.List[object]]::new()
    $ev = @(Get-GapsioProp (Get-GapsioProp $Audit 'summary') 'events')
    if (-not $ev.Count) { return @() }
    $T = { param($en, $de) New-GapsioText -En $en -De $de }
    $list = { param($rows) (@($rows | Select-Object -First 8 | ForEach-Object { "$($_.user) ($($_.at))" })) -join ', ' }
    $off = @($ev | Where-Object { $_.kind -eq 'Offboarding' })
    if ($off.Count) {
        $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'Platform' -Title (& $T "Offboarding package downloaded $($off.Count) time(s) in 30 days" "Offboarding-Paket in 30 Tagen $($off.Count)-mal heruntergeladen") `
                    -Detail (& $T "Downloads by: $(& $list $off). An offboarding script silently removes a device from Defender – attackers use it to blind devices before moving laterally." "Downloads durch: $(& $list $off). Ein Offboarding-Skript entfernt ein Gerät still aus Defender – Angreifer nutzen das, um Geräte vor der lateralen Bewegung blind zu machen.") `
                    -Recommendation (& $T 'Confirm each download against a decommissioning ticket; restrict the permission to download offboarding packages to a small, PIM-protected role.' 'Jeden Download mit einem Außerbetriebnahme-Ticket abgleichen; das Recht zum Herunterladen von Offboarding-Paketen auf eine kleine, PIM-geschützte Rolle beschränken.') -Subject 'audit|offboard' -StableKey))
    }
    $lr = @($ev | Where-Object { $_.kind -eq 'LiveResponse' })
    if ($lr.Count) {
        $people = @($lr | Select-Object -ExpandProperty user -Unique)
        $f.Add((New-GapsioFinding -Severity 'Low' -Category 'Platform' -Title (& $T "$($lr.Count) live response action(s) by $($people.Count) person(s) in 30 days" "$($lr.Count) Live-Response-Aktion(en) durch $($people.Count) Person(en) in 30 Tagen") `
                    -Detail (& $T "Live response runs as SYSTEM on the device. Recent use: $(& $list $lr)." "Live Response läuft auf dem Gerät als SYSTEM. Jüngste Nutzung: $(& $list $lr).") `
                    -Recommendation (& $T 'Check that every session belongs to an incident or ticket and that the people hold live response only through PIM.' 'Prüfen, dass jede Sitzung zu einem Incident oder Ticket gehört und die Personen Live Response nur über PIM halten.') -Subject 'audit|lr' -StableKey))
    }
    $set = @($ev | Where-Object { $_.kind -eq 'Settings' })
    if ($set.Count) {
        $ops = (@($set | Group-Object operation | Sort-Object @{ Expression = 'Count'; Descending = $true }, Name | Select-Object -First 6 | ForEach-Object { "$($_.Name) ($($_.Count))" })) -join ', '
        $f.Add((New-GapsioFinding -Severity 'Low' -Category 'Platform' -Title (& $T "$($set.Count) Defender setting change(s) in the portal in 30 days" "$($set.Count) Defender-Einstellungsänderung(en) im Portal in 30 Tagen") `
                    -Detail (& $T "Changes: $ops. Last by: $(& $list $set). Portal changes (advanced features, indicators, rules) do not appear in any device timeline." "Änderungen: $ops. Zuletzt durch: $(& $list $set). Portal-Änderungen (erweiterte Features, Indikatoren, Regeln) erscheinen in keiner Geräte-Timeline.") `
                    -Recommendation (& $T 'Match the changes against change tickets; forward the unified audit log to the SIEM and alert on tamper protection, EDR in block mode and indicator changes.' 'Änderungen mit Change-Tickets abgleichen; das Unified Audit Log ins SIEM leiten und bei Änderungen an Tamper Protection, EDR im Block-Modus und Indikatoren alarmieren.') -Subject 'audit|settings' -StableKey))
    }
    @($f.ToArray())
}
#endregion

function Get-GapsioPermissionUsage {
    <#
    .SYNOPSIS
    Which unified RBAC permission each person actually used in the last $Days days, derived from what they did
    Mapping per https://learn.microsoft.com/defender-xdr/custom-permissions-details and the legacy-to-unified table in
    https://learn.microsoft.com/defender-xdr/compare-rbac-roles (legacy permission texts:
    https://learn.microsoft.com/defender-endpoint/user-roles):
    - MDE machine actions (requestor)    feature Response: Machine.Read.All
        isolate / restrict / quarantine -> Response ("Active remediation actions")
        antivirus scan, investigation package -> Alerts ("Alerts investigation: run scans, collect investigation packages")
        live response -> Basic, or Advanced when RunScript/PutFile was used
        offboard -> Core security settings ("Manage security settings in Security Center: onboard and offboard devices")
    - MDE alerts (comments; assignee of alerts in progress or resolved)    feature Response: Alert.Read.All -> Alerts
      An alert that is only assigned (status New) is not counted: somebody else may have assigned it.
    - Unified audit log (record type mdatpAudit)    feature Audit: AuditLogsQuery.Read.All -> settings, indicators, roles …
    Returns @{ rows; sources }. rows: one per person and permission (upn, permissionId, permission, actions, count,
    first, last, source). sources: state per usage source – actions/alerts: ok | off | failed; audit: ok | off |
    running | started | failed. Read access leaves no trace here; the portal sign-in covers it.
    #>
    param($AuditRecords, [string]$AuditState = 'off', [int]$Days = 30)
    $since = [DateTime]::UtcNow.AddDays(-$Days)
    $acc = @{}
    $names = @{}; foreach ($p in $script:GapsioXdrPermissionCatalog) { $names[$p.id] = $p.name }
    $add = {
        param([string]$Upn, [string]$PermId, [string]$Action, $At, [string]$Source)
        if (-not $Upn -or $Upn -notmatch '@') { return }   # system / automation requestors are not people
        $when = $null; try { $when = ConvertTo-GapsioUtc $At } catch { return }
        if (-not $when -or $when -lt $since) { return }
        $k = "$($Upn.ToLowerInvariant())|$PermId"
        if (-not $acc.ContainsKey($k)) {
            $acc[$k] = [pscustomobject]@{ upn = $Upn.ToLowerInvariant(); permissionId = $PermId; permission = $(if ($names.ContainsKey($PermId)) { $names[$PermId] } else { $PermId -replace '^other:', 'Other: ' }); actions = @{}; count = 0; first = $when; last = $when; sources = @{} }
        }
        $e = $acc[$k]; $e.count++; $e.actions[$Action] = 1 + [int]$e.actions[$Action]; $e.sources[$Source] = $true
        if ($when -lt $e.first) { $e.first = $when }
        if ($when -gt $e.last) { $e.last = $when }
    }
    $sources = [ordered]@{ actions = 'off'; alerts = 'off'; audit = $AuditState }

    if (Test-GapsioFeature -Name 'response') {
        $sinceText = $since.ToString('yyyy-MM-ddTHH:mm:ssZ')
        $ma = Get-GapsioMdeItems -Path "machineactions?`$filter=creationDateTimeUtc ge $sinceText" -Context 'Permission usage: response actions (Machine.Read.All)'
        $sources.actions = if ($ma.ok) { 'ok' } else { 'failed' }
        foreach ($a in $ma.items) {
            $type = [string](Get-GapsioProp $a 'type')
            $perm = switch -Regex ($type) {
                '^LiveResponse' {
                    $cmds = @(@(Get-GapsioProp $a 'commands') | ForEach-Object { [string](Get-GapsioProp (Get-GapsioProp $_ 'command') 'type') })
                    if ($cmds -match '^(RunScript|PutFile)$') { 'lr-advanced' } else { 'lr-basic' }
                    break
                }
                '^(RunAntiVirusScan|CollectInvestigationPackage)$' { 'alerts'; break }
                '^Offboard$' { 'coresettings'; break }
                default { 'response' }
            }
            & $add ([string](Get-GapsioProp $a 'requestor')) $perm $type (Get-GapsioProp $a 'creationDateTimeUtc') 'Response actions'
        }
        $al = Get-GapsioMdeItems -Path "alerts?`$filter=lastUpdateTime ge $sinceText" -Context 'Permission usage: alerts (Alert.Read.All)'
        $sources.alerts = if ($al.ok) { 'ok' } else { 'failed' }
        foreach ($x in $al.items) {
            foreach ($c in @(Get-GapsioProp $x 'comments')) {
                if ($c) { & $add ([string](Get-GapsioProp $c 'createdBy')) 'alerts' 'Alert comment' (Get-GapsioProp $c 'createdTime') 'Alerts' }
            }
            $who = [string](Get-GapsioProp $x 'assignedTo'); $status = [string](Get-GapsioProp $x 'status')
            if ($who -and $status -in 'InProgress', 'Resolved') {
                $act = if ($status -eq 'Resolved') { 'Alert resolved / classified' } else { 'Alert in progress' }
                $at = Get-GapsioProp $x 'resolvedTime'; if (-not $at) { $at = Get-GapsioProp $x 'lastUpdateTime' }
                & $add $who 'alerts' $act $at 'Alerts'
            }
        }
    }

    if ($AuditState -eq 'ok') {
        foreach ($r in @($AuditRecords)) {
            if (-not $r) { continue }
            $op = [string](Get-GapsioProp $r 'operation')
            $perm = switch -Regex ($op.ToLowerInvariant()) {
                'role|rbac|machinegroup|devicegroup|permission' { 'authorization'; break }
                'indicator|customdetection|detectionrule|suppression|alerttuning' { 'detectiontuning'; break }
                'live ?response' { 'lr-basic'; break }
                'isolat|quarantine|restrict' { 'response'; break }
                'scan|investigationpackage' { 'alerts'; break }
                'onboard|offboard|advancedfeature|tamper|exclusion|setting|webcontent|asr' { 'coresettings'; break }
                'exception|remediation|vulnerab' { 'posture'; break }
                default { "other:$op" }
            }
            & $add ([string](Get-GapsioProp $r 'userPrincipalName')) $perm $op (Get-GapsioProp $r 'createdDateTime') 'Audit log'
        }
    }

    $rows = @($acc.Values | Sort-Object upn, permission | ForEach-Object {
            [pscustomobject]@{
                upn          = $_.upn
                permissionId = $_.permissionId
                permission   = $_.permission
                count        = $_.count
                first        = $_.first.ToString('o')
                last         = $_.last.ToString('o')
                actions      = @($_.actions.GetEnumerator() | Sort-Object @{ Expression = 'Value'; Descending = $true }, Key | ForEach-Object { [pscustomobject]@{ action = $_.Key; count = $_.Value } })
                source       = (@($_.sources.Keys) | Sort-Object) -join ', '
            }
        })
    [pscustomobject]@{ rows = $rows; sources = [pscustomobject]$sources }
}

function Get-GapsioPermissionCoverage {
    <#
    .SYNOPSIS
    Held versus used: one row per person and unified RBAC permission they hold (active or eligible), with
    status Used | Unused | NotMeasurable and a reason code:
      Used          – activity seen (reason 'activity'), or for read access a portal sign-in or activity (reason 'signIn')
      Unused        – every source that can prove use was read successfully and shows nothing (reason 'checked'),
                      or for read access no portal sign-in in the window (reason 'signIn')
      NotMeasurable – noSource (no API shows its use), off.<source> (feature not enabled), running.audit /
                      started.audit (audit query not finished yet), failed.<source>, window (observation too short)
    #>
    param([object[]]$Entitlements, [object[]]$Roles, [object[]]$Usage, $Sources)
    $actionsByRole = @{}; foreach ($r in @($Roles)) { if ($r) { $actionsByRole[[string]$r.id] = @($r.actions) } }
    $used = @{}; foreach ($u in @($Usage)) { if ($u) { $used["$($u.upn)|$($u.permissionId)"] = $u } }
    $resolved = @{}   # action -> catalog entry (roles share actions; resolve each once)
    $held = [ordered]@{}
    foreach ($e in @($Entitlements)) {
        if (-not $e -or $e.principalType -ne 'user' -or $e.state -notin 'Active', 'Eligible' -or -not $e.upn) { continue }
        foreach ($act in @($actionsByRole[[string]$e.roleId])) {
            if (-not $act) { continue }
            if (-not $resolved.ContainsKey($act)) { $resolved[$act] = Resolve-GapsioXdrPermission -Action $act }
            $p = $resolved[$act]
            $k = "$($e.principalId)|$($p.id)"
            if (-not $held.Contains($k)) {
                $held[$k] = [pscustomobject]@{ e = $e; p = $p; roles = [System.Collections.Generic.List[string]]::new(); states = [System.Collections.Generic.List[string]]::new(); ents = [System.Collections.Generic.List[object]]::new() }
            }
            $h = $held[$k]
            if (-not $h.roles.Contains([string]$e.role)) { $h.roles.Add([string]$e.role) }
            if (-not $h.states.Contains([string]$e.state)) { $h.states.Add([string]$e.state) }
            $h.ents.Add($e)
        }
    }
    @(foreach ($h in $held.Values) {
            $e = $h.e; $p = $h.p; $upn = ([string]$e.upn).ToLowerInvariant()
            $u = $used["$upn|$($p.id)"]
            $status = 'NotMeasurable'; $reason = 'noSource'; $last = $null; $count = 0
            if ($p.id -eq 'read') {
                $verdicts = @($h.ents | ForEach-Object { $_.usage })
                $last = @($h.ents | ForEach-Object { $_.lastUsed } | Where-Object { $_ } | Sort-Object -Descending)[0]
                if ($verdicts -contains 'Used') { $status = 'Used'; $reason = 'signIn' }
                elseif ($verdicts -contains 'Unused') { $status = 'Unused'; $reason = 'signIn' }
                else { $reason = 'window' }
            }
            elseif ($u) { $status = 'Used'; $reason = 'activity'; $last = $u.last; $count = $u.count }
            elseif (@($p.requires).Count) {
                $bad = @($p.requires | Where-Object { [string](Get-GapsioProp $Sources $_) -ne 'ok' })
                if (-not $bad.Count) { $status = 'Unused'; $reason = 'checked' }
                else { $s = $bad[0]; $st = [string](Get-GapsioProp $Sources $s); if (-not $st) { $st = 'off' }; $reason = "$st.$s" }
            }
            [pscustomobject]@{
                principalId  = $e.principalId
                upn          = $upn
                displayName  = $e.displayName
                permissionId = $p.id
                permission   = $p.name
                highImpact   = $p.highImpact
                status       = $status
                reason       = $reason
                roles        = @($h.roles)
                states       = @($h.states)
                lastUsed     = $last
                count        = $count
            }
        })
}

function Get-GapsioPermissionUsageFindings {
    <#
    .SYNOPSIS
    One finding per person who holds active (standing) manage permissions that were provably not used in the window.
    People without any portal sign-in are skipped – the finding "Standing Defender permission never used" covers them.
    #>
    param([object[]]$Coverage, [object[]]$Entitlements, [int]$Days = 30)
    $T = { param($en, $de) New-GapsioText -En $en -De $de }
    $neverSignedIn = @{}
    foreach ($e in @($Entitlements | Where-Object { $_.state -eq 'Active' -and $_.privileged -eq $true -and $_.usage -eq 'Unused' -and $_.principalType -eq 'user' })) { $neverSignedIn[[string]$e.principalId] = $true }
    $rows = @($Coverage | Where-Object { $_.status -eq 'Unused' -and $_.permissionId -ne 'read' -and @($_.states) -contains 'Active' -and -not $neverSignedIn.ContainsKey([string]$_.principalId) })
    @(foreach ($g in @($rows | Group-Object principalId)) {
            $r0 = $g.Group[0]
            $perms = @($g.Group | Sort-Object @{ Expression = { [int]$_.highImpact }; Descending = $true }, permission | ForEach-Object { $_.permission })
            $roles = @($g.Group | ForEach-Object { $_.roles } | Sort-Object -Unique) -join ', '
            $high = [bool]@($g.Group | Where-Object { $_.highImpact }).Count
            New-GapsioFinding -Severity $(if ($high) { 'Medium' } else { 'Low' }) -Category 'LeastPrivilege' `
                -Title (& $T "Defender permissions held but not used: $($r0.displayName)" "Defender-Berechtigungen gehalten, aber nicht genutzt: $($r0.displayName)") `
                -Detail (& $T "$($r0.upn) holds $($perms.Count) permission(s) through '$roles' that were not used in the last $Days days: $($perms -join ', ')." "$($r0.upn) hält über '$roles' $($perms.Count) Berechtigung(en), die in den letzten $Days Tagen nicht genutzt wurden: $($perms -join ', ').") `
                -Recommendation (& $T 'Move the person to a narrower custom role without these permissions, or make the role eligible through PIM for groups so it is only active when needed.' 'Die Person in eine engere benutzerdefinierte Rolle ohne diese Berechtigungen verschieben oder die Rolle über PIM für Gruppen eligible machen, damit sie nur bei Bedarf aktiv ist.') `
                -Subject "acc|permunused|$($r0.principalId)"
        })
}

#region Sign-in reality: Conditional Access versus successful Entra sign-ins (feature "hunting", Entra ID P2;
# stage 2 – device code flow and the MFA methods of privileged accounts – from the Graph sign-in logs, Entra ID P1)
# Client apps that use modern authentication; everything else in ClientAppUsed (IMAP4, POP3, Authenticated SMTP,
# Exchange ActiveSync, Other clients …) is legacy authentication that cannot do MFA.
$script:GapsioModernClientApps = @('Browser', 'Mobile Apps and Desktop clients')
$script:GapsioSignInRowLimit = 5000
# Graph sign-in logs (beta: authenticationProtocol and authenticationDetails do not exist in v1.0). Identity and access
# reports allow 5 requests per 10 seconds per app and tenant; pages hold up to 1,000 sign-ins, newest first.
$script:GapsioSignInLogCallsPer10s = 5
$script:GapsioSignInLogCalls = [System.Collections.Generic.List[datetime]]::new()
$script:GapsioSignInLogMaxPages = 5
$script:GapsioSignInLogMaxPagesPerUser = 2
$script:GapsioSignInLogMaxAccounts = 200
$script:GapsioSignInLogSelect = 'id,createdDateTime,userId,userPrincipalName,appDisplayName,status,isInteractive,authenticationProtocol,authenticationDetails,authenticationMethodsUsed,location'
# Phishing-resistant methods as in the built-in authentication strength "Phishing-resistant MFA": passkeys (FIDO2
# security keys, device-bound and synced passkeys), Windows Hello for Business, platform credential for macOS and
# certificate-based authentication (multifactor). Matched on the method names of the sign-in log.
$script:GapsioPhishingResistantPattern = 'fido|passkey|windows hello|platform credential|platform sso'
$script:GapsioCertificatePattern = 'x\.?509|certificate'
# Steps whose MFA was satisfied by an earlier sign-in – the method is not visible in this sign-in.
$script:GapsioCarriedMfaPattern = 'previously satisfied|satisfied by token|claim in (the )?token'

function Get-GapsioPrivilegedAccounts {
    <#
    .SYNOPSIS
    Users with an active, tenant-wide assignment of a highly privileged Entra role ($script:GapsioPrivilegedEntraRoles),
    directly or through a role-assignable group (transitive members). Scoped assignments (administrative unit, single
    app) do not count. Returns { ok; accounts } – accounts: object ID (lower case) -> { objectId; upn; displayName; roles }.
    #>
    $accounts = @{}; $ok = $true
    foreach ($rid in $script:GapsioPrivilegedEntraRoles.Keys) {
        $name = $script:GapsioPrivilegedEntraRoles[$rid]
        $res = Get-GapsioDirectoryRoleAssignments -RoleId $rid
        if (-not $res.ok) { $ok = $false; continue }
        foreach ($a in @($res.items)) {
            if (-not $a -or -not $a.principalId) { continue }
            $scope = [string](Get-GapsioProp $a 'directoryScopeId')
            if ($scope -and $scope -ne '/') { continue }
            $p = Resolve-GapsioPrincipalInfo -Id ([string]$a.principalId) -Expanded (Get-GapsioProp $a 'principal')
            $targets = switch ($p.type) {
                'group' { @(Get-GapsioGroupUsers -GroupId $p.id | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ id = [string]$_.id; upn = [string]$_.userPrincipalName; displayName = [string]$_.displayName } }) }
                'user' { @([pscustomobject]@{ id = [string]$p.id; upn = [string]$p.upn; displayName = [string]$p.displayName }) }
                default { @() }
            }
            foreach ($t in $targets) {
                $k = $t.id.ToLowerInvariant()
                if (-not $accounts.ContainsKey($k)) { $accounts[$k] = [pscustomobject]@{ objectId = $k; upn = $t.upn.ToLowerInvariant(); displayName = $t.displayName; roles = [System.Collections.Generic.List[string]]::new() } }
                if (-not $accounts[$k].roles.Contains($name)) { $accounts[$k].roles.Add($name) }
            }
        }
    }
    [pscustomobject]@{ ok = $ok; accounts = $accounts }
}

function Wait-GapsioSignInLogBudget {
    $now = [DateTime]::UtcNow
    $script:GapsioSignInLogCalls.RemoveAll({ param($t) $t -lt $now.AddSeconds(-10) }) | Out-Null
    if ($script:GapsioSignInLogCalls.Count -ge $script:GapsioSignInLogCallsPer10s) {
        $wait = [int][Math]::Ceiling((($script:GapsioSignInLogCalls[0].AddSeconds(11)) - $now).TotalSeconds)
        if ($wait -gt 0) { Start-Sleep -Seconds $wait }
        $script:GapsioSignInLogCalls.Clear()
    }
    $script:GapsioSignInLogCalls.Add([DateTime]::UtcNow)
}

function Read-GapsioSignInLog {
    <#
    .SYNOPSIS
    Interactive user sign-ins from auditLogs/signIns (beta) for a $filter, at most -MaxPages pages of 1,000 (newest
    first). Throws on errors (403 without Entra ID P1 or permission). Returns { items; truncated }.
    #>
    param([Parameter(Mandatory)][string]$Filter, [int]$MaxPages = 1)
    $uri = "auditLogs/signIns?`$filter=$Filter&`$select=$($script:GapsioSignInLogSelect)&`$top=1000"
    $items = [System.Collections.Generic.List[object]]::new(); $pages = 0
    while ($uri -and $pages -lt $MaxPages) {
        Wait-GapsioSignInLogBudget
        $r = Invoke-GapsioGraph -Beta -Path $uri
        $pages++
        foreach ($i in @(Get-GapsioProp $r 'value')) { if ($i) { $items.Add($i) } }
        $uri = Get-GapsioNextLink -Response $r
    }
    [pscustomobject]@{ items = $items.ToArray(); truncated = [bool]$uri }
}

function Get-GapsioSignInMethods {
    <#
    .SYNOPSIS
    The authentication methods of one sign-in (succeeded steps of authenticationDetails, else authenticationMethodsUsed)
    and whether the sign-in was phishing-resistant: $true, $false, or $null when the MFA came from an earlier sign-in
    ("Previously satisfied") or no method is recorded. A certificate counts as phishing-resistant when no other
    second factor was needed (certificate-based authentication, multifactor).
    #>
    param($SignIn)
    $methods = @(foreach ($s in @(Get-GapsioProp $SignIn 'authenticationDetails')) {
            if (-not $s -or (Get-GapsioProp $s 'succeeded') -eq $false) { continue }
            $m = [string](Get-GapsioProp $s 'authenticationMethod'); if ($m) { $m }
        })
    if (-not $methods.Count) { $methods = @(Get-GapsioProp $SignIn 'authenticationMethodsUsed' | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
    $methods = @($methods | Select-Object -Unique)
    $carried = [bool]@($methods | Where-Object { $_ -match $script:GapsioCarriedMfaPattern }).Count
    $methods = @($methods | Where-Object { $_ -notmatch $script:GapsioCarriedMfaPattern })
    if ($carried -or -not $methods.Count) { return [pscustomobject]@{ methods = $methods; phishingResistant = $null } }
    $strong = [bool]@($methods | Where-Object { $_ -match $script:GapsioPhishingResistantPattern }).Count
    $cert = [bool]@($methods | Where-Object { $_ -match $script:GapsioCertificatePattern }).Count
    $otherFactors = @($methods | Where-Object { $_ -notmatch $script:GapsioPhishingResistantPattern -and $_ -notmatch $script:GapsioCertificatePattern -and $_ -ne 'Password' })
    [pscustomobject]@{ methods = $methods; phishingResistant = ($strong -or ($cert -and -not $otherFactors.Count)) }
}

function Get-GapsioSignInLogReality {
    <#
    .SYNOPSIS
    Sign-in reality, stage 2, from the Graph sign-in logs (AuditLog.Read.All, needs Entra ID P1), last -Days days:
      deviceCode        – one row per account with successful device code flow sign-ins (kind 'devicecode', same
                          shape as the rows of Get-GapsioSignInReality)
      privilegedMethods – per privileged account: the methods of its successful interactive sign-ins and whether they
                          were phishing-resistant ('yes', 'no', 'nosignin', 'unknown')
    A failed read becomes a notice and the state 'unavailable' (methods then 'unknown'), never a failed run.
    #>
    param([int]$Days = 30, [hashtable]$Accounts = @{})
    $since = [DateTime]::UtcNow.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $ctx = 'Sign-in reality (Entra sign-in logs, AuditLog.Read.All, needs Entra ID P1)'
    $iso = { param($v) ConvertTo-GapsioIsoUtc $v }
    $latest = { param($set) (@($set | ForEach-Object { & $iso (Get-GapsioProp $_ 'createdDateTime') } | Where-Object { $_ } | Sort-Object -Descending))[0] }
    $succeeded = { param($s) $st = Get-GapsioProp $s 'status'; -not $st -or [int](Get-GapsioProp $st 'errorCode') -eq 0 }
    $out = [ordered]@{ deviceCodeState = 'ok'; methodsState = 'ok'; deviceCodeTruncated = $false; deviceCode = @(); privilegedMethods = @() }
    $denied = $false

    try {
        $dc = Read-GapsioSignInLog -Filter "createdDateTime ge $since and authenticationProtocol eq 'deviceCode'" -MaxPages $script:GapsioSignInLogMaxPages
        $out.deviceCodeTruncated = $dc.truncated
        if ($dc.truncated) { Add-GapsioWarning "${ctx}: more than $($script:GapsioSignInLogMaxPages * 1000) device code sign-ins – only the newest are evaluated." }
        $ok = @($dc.items | Where-Object { (& $succeeded $_) -and (Get-GapsioProp $_ 'userId') })
        $out.deviceCode = @(foreach ($g in @($ok | Group-Object { ([string]$_.userId).ToLowerInvariant() })) {
                $a = @($g.Group); $oid = [string]$g.Name
                $roles = if ($Accounts.ContainsKey($oid)) { @($Accounts[$oid].roles) } else { @() }
                [pscustomobject][ordered]@{
                    kind = 'devicecode'; upn = ([string]$a[0].userPrincipalName).ToLowerInvariant(); objectId = $oid; signIns = $a.Count; lastSeen = (& $latest $a)
                    apps = @($a | ForEach-Object { [string](Get-GapsioProp $_ 'appDisplayName') } | Where-Object { $_ } | Sort-Object -Unique | Select-Object -First 5)
                    clients = @()
                    countries = @($a | ForEach-Object { [string](Get-GapsioProp (Get-GapsioProp $_ 'location') 'countryOrRegion') } | Where-Object { $_ } | Sort-Object -Unique | Select-Object -First 5)
                    maxRisk = 0; privilegedRoles = $roles; privileged = [bool]$roles.Count
                }
            })
    }
    catch {
        Add-GapsioWarning "${ctx}: $(Get-GapsioErrorText -Exception $_.Exception -Context $ctx)"
        $out.deviceCodeState = 'unavailable'
        $denied = ($_.Exception.Data['Status'] -eq 403 -or $_.Exception.Message -match '^HTTP 403\b')
    }

    $ids = @($Accounts.Keys | Sort-Object)
    if (-not $ids.Count) { $out.methodsState = 'none' }
    if ($ids.Count -gt $script:GapsioSignInLogMaxAccounts) { Add-GapsioWarning "${ctx}: $($ids.Count) privileged accounts – the sign-in methods of only the first $($script:GapsioSignInLogMaxAccounts) are read." }
    if ($denied) { $out.methodsState = 'unavailable' }
    $n = 0
    $out.privilegedMethods = @(foreach ($oid in $ids) {
            $acc = $Accounts[$oid]; $n++
            $row = [ordered]@{
                key = Get-GapsioHash "pm|$oid"; fp = $null; label = $acc.upn; state = 'unknown'
                objectId = $oid; upn = $acc.upn; displayName = $acc.displayName; roles = @($acc.roles | Sort-Object); methods = @(); weakMethods = @(); weakApps = @()
                phishingResistant = 'unknown'; signIns = 0; weakSignIns = 0; lastSignIn = $null; lastWeakSignIn = $null; truncated = $false
            }
            if ($out.methodsState -eq 'ok' -and $n -le $script:GapsioSignInLogMaxAccounts) {
                try {
                    $res = Read-GapsioSignInLog -Filter "userId eq '$oid' and createdDateTime ge $since and status/errorCode eq 0" -MaxPages $script:GapsioSignInLogMaxPagesPerUser
                    $si = @($res.items | Where-Object { (& $succeeded $_) -and (Get-GapsioProp $_ 'isInteractive') -ne $false })
                    $cls = @(foreach ($s in $si) { [pscustomobject]@{ signIn = $s; m = (Get-GapsioSignInMethods -SignIn $s) } })
                    $weak = @($cls | Where-Object { $_.m.phishingResistant -eq $false })
                    $strong = @($cls | Where-Object { $_.m.phishingResistant -eq $true })
                    $row.methods = @($cls | ForEach-Object { $_.m.methods } | Where-Object { $_ } | Sort-Object -Unique)
                    $row.weakMethods = @($weak | ForEach-Object { $_.m.methods } | Where-Object { $_ } | Sort-Object -Unique)
                    $row.weakApps = @($weak | ForEach-Object { [string](Get-GapsioProp $_.signIn 'appDisplayName') } | Where-Object { $_ } | Sort-Object -Unique | Select-Object -First 5)
                    $row.signIns = $si.Count; $row.weakSignIns = $weak.Count; $row.truncated = $res.truncated
                    $row.lastSignIn = & $latest $si
                    $row.lastWeakSignIn = & $latest @($weak | ForEach-Object { $_.signIn })
                    $row.phishingResistant = if (-not $si.Count) { 'nosignin' } elseif ($weak.Count) { 'no' } elseif ($strong.Count) { 'yes' } else { 'unknown' }
                }
                catch {
                    Add-GapsioWarning "${ctx}: $(Get-GapsioErrorText -Exception $_.Exception -Context $ctx)"
                    $out.methodsState = 'unavailable'
                }
            }
            $row.state = $row.phishingResistant
            $row.fp = Get-GapsioHash "$($row.phishingResistant)|$($row.roles -join ',')|$($row.methods -join ',')"
            [pscustomobject]$row
        })
    [pscustomobject]$out
}

function Get-GapsioSignInReality {
    <#
    .SYNOPSIS
    Successful Entra sign-ins of the last days that Conditional Access should have blocked or stepped up, from the
    Advanced Hunting table EntraIdSignInEvents (ThreatHunting.Read.All; the table needs Entra ID P2). One row per kind
    and account; a sign-in counts for the first matching kind only:
      legacy       – legacy authentication client (not Browser / Mobile Apps and Desktop clients)
      risky        – aggregated sign-in risk medium or high
      noca         – interactive member sign-in to which no Conditional Access policy applied
      singlefactor – interactive member sign-in without an MFA requirement from a device that is not compliant
    Returns $null when the feature is off or the table cannot be read (the run gets a notice).
    #>
    param([int]$Days = 30, [hashtable]$Privileged = @{})
    $modern = (@($script:GapsioModernClientApps | ForEach-Object { "`"$_`"" })) -join ', '
    $query = @"
// GapsioSignIns
EntraIdSignInEvents
| where Timestamp > ago(${Days}d) and ErrorCode == 0 and isnotempty(AccountUpn)
| extend Interactive = LogonType has "interactiveUser" and LogonType !has "nonInteractiveUser"
| extend Kind = case(
    isnotempty(ClientAppUsed) and ClientAppUsed !in~ ($modern), "legacy",
    RiskLevelAggregated >= 50, "risky",
    Interactive and IsGuestUser == false and ConditionalAccessStatus == 2, "noca",
    Interactive and IsGuestUser == false and AuthenticationRequirement =~ "singleFactorAuthentication" and IsCompliant != 1, "singlefactor",
    "")
| where isnotempty(Kind)
| summarize SignIns = count(), LastSeen = max(Timestamp), Apps = make_set(Application, 5), Clients = make_set(ClientAppUsed, 5), Countries = make_set(Country, 5), MaxRisk = max(RiskLevelAggregated) by Kind, AccountUpn = tolower(AccountUpn), AccountObjectId
| top $($script:GapsioSignInRowLimit) by SignIns desc
"@
    $rows = Invoke-GapsioHuntingSafe -Query $query -Context 'Sign-in reality (EntraIdSignInEvents, needs Entra ID P2)' -Timespan "P$($Days)D" -NoShard
    if ($null -eq $rows) { return $null }
    $asList = { param($v) if ($v -is [string]) { try { @($v | ConvertFrom-Json -ErrorAction Stop) } catch { @($v) } } else { @($v) } }
    @(foreach ($r in @($rows)) {
            if (-not $r) { continue }
            $kind = [string](Get-GapsioProp $r 'Kind'); $upn = [string](Get-GapsioProp $r 'AccountUpn'); $oid = ([string](Get-GapsioProp $r 'AccountObjectId')).ToLowerInvariant()
            if (-not $kind -or -not $upn) { continue }
            $roles = if ($oid -and $Privileged.ContainsKey($oid)) { @($Privileged[$oid]) } else { @() }
            [pscustomobject][ordered]@{
                kind = $kind; upn = $upn; objectId = $oid; signIns = [int](Get-GapsioProp $r 'SignIns'); lastSeen = ConvertTo-GapsioIsoUtc (Get-GapsioProp $r 'LastSeen')
                apps = @(& $asList (Get-GapsioProp $r 'Apps') | Where-Object { $_ } | ForEach-Object { [string]$_ })
                clients = @(& $asList (Get-GapsioProp $r 'Clients') | Where-Object { $_ } | ForEach-Object { [string]$_ })
                countries = @(& $asList (Get-GapsioProp $r 'Countries') | Where-Object { $_ } | ForEach-Object { [string]$_ })
                maxRisk = [int](Get-GapsioProp $r 'MaxRisk'); privilegedRoles = $roles; privileged = [bool]$roles.Count
            }
        })
}

function Get-GapsioSignInFindings {
    <#
    .SYNOPSIS
    Findings from Get-GapsioSignInReality and Get-GapsioSignInLogReality: one per privileged account (highly privileged
    Entra roles) that signed in without MFA or without any Conditional Access policy, used the device code flow or
    signed in with a method that is not phishing-resistant, plus one aggregated finding per kind.
    #>
    param([object[]]$Rows, [int]$Days = 30, [object[]]$PrivilegedMethods = @())
    $f = [System.Collections.Generic.List[object]]::new()
    $rows = @($Rows | Where-Object { $_ })
    $pm = @($PrivilegedMethods | Where-Object { $_ })
    if (-not $rows.Count -and -not $pm.Count) { return @() }
    $T = { param($en, $de) New-GapsioText -En $en -De $de }
    $top = { param($set) (@($set | Sort-Object @{ Expression = 'signIns'; Descending = $true }, upn | Select-Object -First 10 | ForEach-Object { "$($_.upn) ($($_.signIns))" })) -join ', ' }
    $sum = { param($set) [int](@($set | Measure-Object -Property signIns -Sum).Sum) }

    $priv = @($rows | Where-Object { $_.privileged -and $_.kind -in 'noca', 'singlefactor' })
    foreach ($g in @($priv | Group-Object objectId)) {
        $a = @($g.Group); $first = $a[0]
        $roles = (@($a | ForEach-Object { $_.privilegedRoles } | Sort-Object -Unique)) -join ', '
        $n = & $sum $a
        $noCa = [bool]@($a | Where-Object { $_.kind -eq 'noca' }).Count
        $apps = (@($a | ForEach-Object { $_.apps } | Sort-Object -Unique | Select-Object -First 5)) -join ', '
        $last = (@($a | ForEach-Object { $_.lastSeen } | Sort-Object -Descending))[0]
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'SignIn' -Title (& $T "Privileged account signs in without MFA: $($first.upn)" "Privilegiertes Konto meldet sich ohne MFA an: $($first.upn)") `
                    -Detail (& $T "$n successful interactive sign-in(s) in $Days days $(if ($noCa) { 'to which no Conditional Access policy applied' } else { 'without an MFA requirement from a device that is not compliant' }). Roles: $roles. Apps: $apps. Last: $last. One phished password is enough to take over this account." "$n erfolgreiche interaktive Anmeldung(en) in $Days Tagen, $(if ($noCa) { 'auf die keine Conditional-Access-Richtlinie gegriffen hat' } else { 'ohne MFA-Anforderung von einem nicht konformen Gerät' }). Rollen: $roles. Apps: $apps. Zuletzt: $last. Ein abgefangenes Passwort reicht, um dieses Konto zu übernehmen.") `
                    -Recommendation (& $T 'Require phishing-resistant MFA for all administrator roles with a Conditional Access policy (template "Require phishing-resistant multifactor authentication for administrators") and check the exclusions of existing policies.' 'Für alle Administratorrollen per Conditional Access phishing-resistente MFA verlangen (Vorlage „Phishing-resistente MFA für Administratoren verlangen“) und die Ausschlüsse bestehender Richtlinien prüfen.') -Subject "signin|priv|$($g.Name)"))
    }

    $legacy = @($rows | Where-Object { $_.kind -eq 'legacy' })
    if ($legacy.Count) {
        $clients = (@($legacy | ForEach-Object { $_.clients } | Group-Object | Sort-Object @{ Expression = 'Count'; Descending = $true }, Name | ForEach-Object { $_.Name })) -join ', '
        $privCount = @($legacy | Where-Object { $_.privileged }).Count
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'SignIn' -Title (& $T "Legacy authentication succeeded for $($legacy.Count) account(s) in $Days days" "Legacy-Authentifizierung für $($legacy.Count) Konto/Konten in $Days Tagen erfolgreich") `
                    -Detail (& $T "$(& $sum $legacy) successful sign-in(s) with clients that cannot do MFA: $clients$(if ($privCount) { " – $privCount of the accounts hold a privileged role" }). Accounts: $(& $top $legacy). Password spray attacks target exactly these protocols." "$(& $sum $legacy) erfolgreiche Anmeldung(en) mit Clients, die keine MFA können: $clients$(if ($privCount) { " – $privCount der Konten haben eine privilegierte Rolle" }). Konten: $(& $top $legacy). Password-Spray-Angriffe zielen genau auf diese Protokolle.") `
                    -Recommendation (& $T 'Block legacy authentication with a Conditional Access policy (template "Block legacy authentication"), move the remaining devices and scanners to modern authentication or OAuth SMTP, and disable SMTP AUTH, POP and IMAP per mailbox where they are not needed.' 'Legacy-Authentifizierung per Conditional Access blockieren (Vorlage „Legacy-Authentifizierung blockieren“), verbleibende Geräte und Scanner auf moderne Authentifizierung bzw. OAuth-SMTP umstellen und SMTP AUTH, POP und IMAP pro Postfach abschalten, wo sie nicht gebraucht werden.') -Subject 'signin|legacy' -StableKey))
    }

    $risky = @($rows | Where-Object { $_.kind -eq 'risky' })
    if ($risky.Count) {
        $high = @($risky | Where-Object { $_.maxRisk -ge 100 }).Count
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'SignIn' -Title (& $T "Risky sign-ins succeeded for $($risky.Count) account(s) in $Days days" "Riskante Anmeldungen für $($risky.Count) Konto/Konten in $Days Tagen erfolgreich") `
                    -Detail (& $T "$(& $sum $risky) successful sign-in(s) that Entra ID Protection rated medium or high risk ($high account(s) with high risk). Accounts: $(& $top $risky). A sign-in that Microsoft already considers risky should be challenged or blocked, not let through." "$(& $sum $risky) erfolgreiche Anmeldung(en), die Entra ID Protection mit mittlerem oder hohem Risiko bewertet hat ($high Konto/Konten mit hohem Risiko). Konten: $(& $top $risky). Eine Anmeldung, die Microsoft bereits als riskant einstuft, sollte abgefragt oder blockiert und nicht durchgelassen werden.") `
                    -Recommendation (& $T 'Create a risk-based Conditional Access policy: sign-in risk medium and high → require MFA (high → block or require password change), then investigate the listed accounts in Entra ID Protection.' 'Eine risikobasierte Conditional-Access-Richtlinie anlegen: Anmelderisiko mittel und hoch → MFA verlangen (hoch → blockieren oder Kennwortänderung verlangen), danach die genannten Konten in Entra ID Protection untersuchen.') -Subject 'signin|risky' -StableKey))
    }

    $noca = @($rows | Where-Object { $_.kind -eq 'noca' -and -not $_.privileged })
    if ($noca.Count) {
        $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'SignIn' -Title (& $T "$($noca.Count) account(s) signed in without any Conditional Access policy" "$($noca.Count) Konto/Konten ohne jede Conditional-Access-Richtlinie angemeldet") `
                    -Detail (& $T "$(& $sum $noca) successful interactive sign-in(s) in $Days days to which no Conditional Access policy applied – the accounts or apps are outside every policy, or excluded from all of them. Accounts: $(& $top $noca)." "$(& $sum $noca) erfolgreiche interaktive Anmeldung(en) in $Days Tagen, auf die keine Conditional-Access-Richtlinie gegriffen hat – die Konten oder Apps liegen außerhalb jeder Richtlinie oder sind aus allen ausgeschlossen. Konten: $(& $top $noca).") `
                    -Recommendation (& $T 'Add a baseline policy for all users and all resources (require MFA), keep exclusions to break-glass accounts and review exclusion groups regularly.' 'Eine Basis-Richtlinie für alle Benutzer und alle Ressourcen anlegen (MFA verlangen), Ausschlüsse auf Notfallkonten beschränken und Ausschlussgruppen regelmäßig überprüfen.') -Subject 'signin|noca' -StableKey))
    }

    $single = @($rows | Where-Object { $_.kind -eq 'singlefactor' -and -not $_.privileged })
    if ($single.Count) {
        $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'SignIn' -Title (& $T "$($single.Count) account(s) signed in without MFA from unmanaged devices" "$($single.Count) Konto/Konten ohne MFA von nicht verwalteten Geräten angemeldet") `
                    -Detail (& $T "$(& $sum $single) successful interactive sign-in(s) in $Days days for which Conditional Access required no MFA although the device was not compliant. Accounts: $(& $top $single)." "$(& $sum $single) erfolgreiche interaktive Anmeldung(en) in $Days Tagen, für die Conditional Access keine MFA verlangt hat, obwohl das Gerät nicht konform war. Konten: $(& $top $single).") `
                    -Recommendation (& $T 'Require MFA or a compliant device for all users and resources; check trusted-location and app exclusions that let these sign-ins through.' 'Für alle Benutzer und Ressourcen MFA oder ein konformes Gerät verlangen; Ausschlüsse für vertrauenswürdige Standorte und Apps prüfen, die diese Anmeldungen durchlassen.') -Subject 'signin|singlefactor' -StableKey))
    }

    $dcRec = (& $T 'Block the device code flow with a Conditional Access policy (Conditions > Authentication flows > Device code flow, grant: Block) for all users and exclude only the devices that really need it, for example meeting room devices in a named location. Review the recent activity and sessions of the listed accounts.' 'Den Gerätecode-Flow per Conditional Access blockieren (Bedingungen > Authentifizierungsflows > Gerätecode-Flow, Gewähren: Blockieren) – für alle Benutzer, ausgenommen nur Geräte, die ihn wirklich brauchen, etwa Besprechungsraum-Geräte an einem benannten Standort. Die letzte Aktivität und die Sitzungen der genannten Konten prüfen.')
    foreach ($r in @($rows | Where-Object { $_.kind -eq 'devicecode' -and $_.privileged })) {
        $roles = (@($r.privilegedRoles | Sort-Object -Unique)) -join ', '
        $apps = (@($r.apps)) -join ', '
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'SignIn' -Title (& $T "Privileged account signed in with the device code flow: $($r.upn)" "Privilegiertes Konto hat sich mit dem Gerätecode-Flow angemeldet: $($r.upn)") `
                    -Detail (& $T "$($r.signIns) successful sign-in(s) with the device code flow in $Days days. Roles: $roles. Apps: $apps. Last: $($r.lastSeen). In device code phishing (for example Storm-2372) the attacker sends a code that the victim enters on the Microsoft sign-in page – the attacker then receives the tokens, MFA included." "$($r.signIns) erfolgreiche Anmeldung(en) mit dem Gerätecode-Flow in $Days Tagen. Rollen: $roles. Apps: $apps. Zuletzt: $($r.lastSeen). Beim Gerätecode-Phishing (zum Beispiel Storm-2372) schickt der Angreifer einen Code, den das Opfer auf der Microsoft-Anmeldeseite eingibt – der Angreifer erhält danach die Tokens, MFA eingeschlossen.") `
                    -Recommendation $dcRec -Subject "signin|devicecode|$($r.objectId)" -StableKey))
    }
    $dcRest = @($rows | Where-Object { $_.kind -eq 'devicecode' -and -not $_.privileged })
    if ($dcRest.Count) {
        $apps = (@($dcRest | ForEach-Object { $_.apps } | Group-Object | Sort-Object @{ Expression = 'Count'; Descending = $true }, Name | Select-Object -First 10 | ForEach-Object { $_.Name })) -join ', '
        $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'SignIn' -Title (& $T "Device code flow used by $($dcRest.Count) account(s) in $Days days" "Gerätecode-Flow von $($dcRest.Count) Konto/Konten in $Days Tagen genutzt") `
                    -Detail (& $T "$(& $sum $dcRest) successful sign-in(s) with the device code flow. Apps: $apps. Accounts: $(& $top $dcRest). Device code phishing is one of the most common current attacks on Microsoft 365 accounts; Microsoft recommends blocking the flow wherever possible." "$(& $sum $dcRest) erfolgreiche Anmeldung(en) mit dem Gerätecode-Flow. Apps: $apps. Konten: $(& $top $dcRest). Gerätecode-Phishing gehört derzeit zu den häufigsten Angriffen auf Microsoft-365-Konten; Microsoft empfiehlt, den Flow zu blockieren, wo immer es geht.") `
                    -Recommendation $dcRec -Subject 'signin|devicecode' -StableKey))
    }

    foreach ($m in @($pm | Where-Object { $_.phishingResistant -eq 'no' })) {
        $roles = (@($m.roles)) -join ', '
        $weak = (@($m.weakMethods)) -join ', '
        $apps = (@($m.weakApps)) -join ', '
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'SignIn' -Title (& $T "Privileged account signs in without phishing-resistant MFA: $($m.upn)" "Privilegiertes Konto meldet sich ohne phishing-resistente MFA an: $($m.upn)") `
                    -Detail (& $T "$($m.weakSignIns) of $($m.signIns) successful interactive sign-in(s) in $Days days used methods that can be phished: $weak. Roles: $roles. Apps: $apps. Last: $($m.lastWeakSignIn). Adversary-in-the-middle kits relay passwords, push approvals and one-time codes in real time; only passkeys (FIDO2), Windows Hello for Business, platform credential for macOS and certificate-based authentication are bound to the real sign-in page." "$($m.weakSignIns) von $($m.signIns) erfolgreichen interaktiven Anmeldung(en) in $Days Tagen nutzten Methoden, die sich abfangen lassen: $weak. Rollen: $roles. Apps: $apps. Zuletzt: $($m.lastWeakSignIn). Adversary-in-the-Middle-Kits leiten Passwörter, Push-Bestätigungen und Einmalcodes in Echtzeit weiter; nur Passkeys (FIDO2), Windows Hello for Business, Plattform-Anmeldeinformationen für macOS und zertifikatbasierte Authentifizierung sind an die echte Anmeldeseite gebunden.") `
                    -Recommendation (& $T 'Register a passkey (FIDO2 security key or passkey in Microsoft Authenticator) or Windows Hello for Business for this account and require the built-in authentication strength "Phishing-resistant MFA" for administrator roles with a Conditional Access policy.' 'Für dieses Konto einen Passkey (FIDO2-Sicherheitsschlüssel oder Passkey in Microsoft Authenticator) oder Windows Hello for Business registrieren und per Conditional Access für Administratorrollen die integrierte Authentifizierungsstärke „Phishing-resistente MFA“ verlangen.') `
                    -Subject "signin|weakmfa|$($m.objectId)" -StableKey))
    }
    @($f.ToArray())
}

function Get-GapsioSignInSummary {
    param($Rows, [int]$Days = 30, $Log)
    $state = if (-not (Test-GapsioFeature -Name 'hunting')) { 'off' } elseif ($null -eq $Rows) { 'unavailable' } else { 'ok' }
    $r = @($Rows | Where-Object { $_ })
    $acc = { param($k) @($r | Where-Object { $_.kind -eq $k }).Count }
    $si = { param($k) [int](@($r | Where-Object { $_.kind -eq $k } | Measure-Object -Property signIns -Sum).Sum) }
    $dc = @($(if ($Log) { $Log.deviceCode }) | Where-Object { $_ })
    $pm = @($(if ($Log) { $Log.privilegedMethods }) | Where-Object { $_ })
    $pmCount = { param($v) @($pm | Where-Object { $_.phishingResistant -eq $v }).Count }
    [ordered]@{
        state = $state; days = $Days; truncated = ($r.Count -ge $script:GapsioSignInRowLimit)
        legacyAccounts = (& $acc 'legacy'); legacySignIns = (& $si 'legacy')
        riskyAccounts = (& $acc 'risky'); riskySignIns = (& $si 'risky')
        noCaAccounts = (& $acc 'noca'); noCaSignIns = (& $si 'noca')
        singleFactorAccounts = (& $acc 'singlefactor'); singleFactorSignIns = (& $si 'singlefactor')
        privilegedAccounts = @($r | Where-Object { $_.privileged -and $_.kind -in 'noca', 'singlefactor' } | Select-Object -ExpandProperty objectId -Unique).Count
        deviceCodeState = $(if ($Log) { $Log.deviceCodeState } else { 'unavailable' }); deviceCodeTruncated = $(if ($Log) { [bool]$Log.deviceCodeTruncated } else { $false })
        deviceCodeAccounts = $dc.Count; deviceCodeSignIns = [int](@($dc | Measure-Object -Property signIns -Sum).Sum); deviceCodePrivileged = @($dc | Where-Object { $_.privileged }).Count
        methodsState = $(if ($Log) { $Log.methodsState } else { 'unavailable' })
        privilegedTotal = $pm.Count; privilegedPhishingResistant = (& $pmCount 'yes'); privilegedNotPhishingResistant = (& $pmCount 'no')
        privilegedNoSignIn = (& $pmCount 'nosignin'); privilegedUnknown = (& $pmCount 'unknown')
    }
}
#endregion

function Invoke-GapsioAccessCollection {
    <#
    .SYNOPSIS
    Full run of the access module; writes the snapshot and drift to storage.
    #>
    Reset-GapsioWarnings
    Reset-GapsioAccessCache
    $started = [DateTime]::UtcNow
    Write-Information "Gapsio access: start $($started.ToString('o'))" -InformationAction Continue
    $signInDays = 30
    $unusedDays = [int](Get-GapsioSetting -Name 'GAPSIO_ACCESS_UNUSED_DAYS' -Default '30')
    $prev = Get-GapsioBlob -Container 'state' -Name 'access-latest.json'

    $rows = [System.Collections.Generic.List[object]]::new()
    $audiences = [System.Collections.Generic.List[object]]::new()
    $groupGrants = @{}   # groupId -> list of rights the group grants

    #region Unified RBAC roles
    $roleById = @{}
    $roles = [System.Collections.Generic.List[object]]::new()
    $defs = Invoke-GapsioGraphSafe -Beta -All -Context 'Defender unified RBAC role definitions (RoleManagement.Read.Defender)' -Path 'roleManagement/defender/roleDefinitions'
    foreach ($d in @($defs)) {
        if (-not $d) { continue }
        $actions = @(foreach ($rp in @($d.rolePermissions)) { if ($rp) { @($rp.allowedResourceActions) } }) | Where-Object { $_ } | ForEach-Object { [string]$_ }
        $groups = @($actions | ForEach-Object { if ($_ -match '^microsoft\.xdr/([^/]+)/') { $Matches[1] } } | Sort-Object -Unique)
        $priv = [bool]@($actions | Where-Object { $a = $_; @($script:GapsioXdrHighImpact | Where-Object { $a -like "*$_*" }).Count -gt 0 }).Count
        $r = [pscustomobject]@{
            platform = 'Defender'; id = [string]$d.id; name = [string]$d.displayName; description = [string](Get-GapsioProp $d 'description')
            builtIn = [bool](Get-GapsioProp $d 'isBuiltIn'); privileged = $priv; actions = @($actions); permissionGroups = @($groups)
        }
        $roleById[[string]$d.id] = $r
        if ($d.templateId) { $roleById[[string]$d.templateId] = $r }
        $roles.Add($r)
    }
    $roleOf = { param($id) if ($roleById.ContainsKey([string]$id)) { $roleById[[string]$id] } else { [pscustomobject]@{ id = [string]$id; name = [string]$id; privileged = $null; permissionGroups = @() } } }
    #endregion

    #region Unified RBAC assignments
    $assignments = @(Invoke-GapsioGraphSafe -Beta -All -Context 'Defender unified RBAC role assignments (RoleManagement.Read.Defender)' -Path 'roleManagement/defender/roleAssignments')
    Resolve-GapsioPrincipalBatch -Ids @($assignments | ForEach-Object { @(Get-GapsioProp $_ 'principalIds') } | ForEach-Object { [string]$_ })
    foreach ($a in $assignments) {
        if (-not $a) { continue }
        $role = & $roleOf $a.roleDefinitionId
        $scope = Get-GapsioXdrScope -AppScopeIds @(Get-GapsioProp $a 'appScopeIds') -DirectoryScopeIds @(Get-GapsioProp $a 'directoryScopeIds')
        $aName = [string](Get-GapsioProp $a 'displayName')
        foreach ($principalId in @(Get-GapsioProp $a 'principalIds')) {
            if (-not $principalId) { continue }
            $p = Resolve-GapsioPrincipalInfo -Id ([string]$principalId) -Expanded $null
            if ($p.type -eq 'group') {
                if (-not $groupGrants.ContainsKey($p.id)) { $groupGrants[$p.id] = [System.Collections.Generic.List[object]]::new() }
                $groupGrants[$p.id].Add([pscustomobject]@{ roleId = $role.id; role = $role.name; privileged = $role.privileged; permissionGroups = $role.permissionGroups; scope = $scope; assignment = $aName })
            }
            else {
                $rows.Add((New-GapsioEntitlement -PrincipalId $p.id -PrincipalType $p.type -Upn $p.upn -DisplayName $p.displayName -RoleId $role.id -Role $role.name `
                            -Privileged $role.privileged -PermissionGroups $role.permissionGroups -State 'Active' -Via 'direct' -Assignment $aName -Scope $scope))
            }
        }
    }
    #endregion

    #region Groups -> users (active via group) and PIM for groups (eligible)
    $activations = @{}
    foreach ($gid in @($groupGrants.Keys)) {
        $gname = Get-GapsioGroupNameCached $gid
        foreach ($u in @(Get-GapsioGroupUsers -GroupId $gid)) {
            if (-not $u) { continue }
            foreach ($g in $groupGrants[$gid]) {
                $rows.Add((New-GapsioEntitlement -PrincipalId ([string]$u.id) -PrincipalType 'user' -Upn ([string]$u.userPrincipalName) -DisplayName ([string]$u.displayName) `
                            -RoleId $g.roleId -Role $g.role -Privileged $g.privileged -PermissionGroups $g.permissionGroups -State 'Active' -Via "Group: $gname" -Assignment $g.assignment -Scope $g.scope))
            }
        }
        $inst = Invoke-GapsioGraphSafe -All -Context "PIM for groups '$gname'" -Path "identityGovernance/privilegedAccess/group/eligibilityScheduleInstances?`$filter=groupId eq '$gid'"
        if (-not @($inst).Count) { continue }
        $activations[$gid] = Get-GapsioPimGroupActivations -GroupId $gid
        foreach ($i in @($inst)) {
            if (-not $i -or [string]$i.accessId -ne 'member') { continue }
            $p = Resolve-GapsioPrincipalInfo -Id ([string]$i.principalId) -Expanded $null
            $targets = if ($p.type -eq 'group') { @(Get-GapsioGroupUsers -GroupId $p.id | ForEach-Object { [pscustomobject]@{ id = $_.id; upn = $_.userPrincipalName; displayName = $_.displayName } }) } else { @($p) }
            foreach ($t in $targets) {
                foreach ($g in $groupGrants[$gid]) {
                    $e = New-GapsioEntitlement -PrincipalId ([string]$t.id) -PrincipalType 'user' -Upn ([string]$t.upn) -DisplayName ([string]$t.displayName) `
                        -RoleId $g.roleId -Role $g.role -Privileged $g.privileged -PermissionGroups $g.permissionGroups -State 'Eligible' `
                        -Via "PIM for groups: $gname" -Assignment $g.assignment -Scope $g.scope -End ([string]$i.endDateTime)
                    if ($activations[$gid].ContainsKey([string]$t.id)) { $e.lastActivated = $activations[$gid][[string]$t.id] }
                    $rows.Add($e)
                }
            }
        }
    }
    #endregion

    #region Access packages that grant a role-holding group
    if ($groupGrants.Count -gt 0) {
        $aps = Invoke-GapsioGraphSafe -All -Context 'Access Packages' -Path 'identityGovernance/entitlementManagement/accessPackages?$expand=assignmentPolicies'
        $apGrants = @{}
        foreach ($ap in @($aps)) {
            if (-not $ap) { continue }
            $detail = $null
            try { $detail = Invoke-GapsioGraph -Path "identityGovernance/entitlementManagement/accessPackages/$($ap.id)?`$expand=resourceRoleScopes(`$expand=role(`$expand=resource),scope)" }
            catch { $detail = Invoke-GapsioGraphSafe -Context "Resources of access package '$($ap.displayName)'" -Path "identityGovernance/entitlementManagement/accessPackages/$($ap.id)?`$expand=resourceRoleScopes(`$expand=role,scope)" }
            $grants = [System.Collections.Generic.List[object]]::new()
            foreach ($rrs in @(Get-GapsioProp $detail 'resourceRoleScopes')) {
                if (-not $rrs) { continue }
                $role = Get-GapsioProp $rrs 'role'; $scopeObj = Get-GapsioProp $rrs 'scope'
                if ([string](Get-GapsioProp $role 'originSystem') -ne 'AadGroup' -or [string](Get-GapsioProp $role 'originId') -notmatch '^Member') { continue }
                $resOrigin = [string](Get-GapsioProp (Get-GapsioProp $role 'resource') 'originId')
                $gid = if ($resOrigin) { $resOrigin } else { [string](Get-GapsioProp $scopeObj 'originId') }
                if (-not $groupGrants.ContainsKey($gid)) { continue }
                foreach ($g in $groupGrants[$gid]) { $grants.Add([pscustomobject]@{ roleId = $g.roleId; role = $g.role; privileged = $g.privileged; permissionGroups = $g.permissionGroups; scope = $g.scope; assignment = $g.assignment; via = "via group $(Get-GapsioGroupNameCached $gid)" }) }
            }
            if ($grants.Count -eq 0) { continue }
            $apGrants[[string]$ap.id] = $grants

            foreach ($pol in @($ap.assignmentPolicies)) {
                if (-not $pol) { continue }
                if (-not [bool](Get-GapsioProp (Get-GapsioProp $pol 'requestorSettings') 'enableTargetsToSelfAddAccess')) { continue }
                $scopeKind = [string](Get-GapsioProp $pol 'allowedTargetScope')
                if ($scopeKind -in 'allMemberUsers', 'allDirectoryUsers', 'allExternalUsers', 'allConfiguredConnectedOrganizationUsers') {
                    $audiences.Add([pscustomobject]@{
                            key = Get-GapsioHash "aud|$($ap.id)|$($pol.id)"; fp = Get-GapsioHash ((@($grants | ForEach-Object { $_.roleId }) -join ';') + $scopeKind)
                            label = "Access package '$($ap.displayName)' requestable by $scopeKind"; state = $scopeKind
                            audience = $scopeKind; accessPackageId = [string]$ap.id; accessPackage = [string]$ap.displayName; policy = [string]$pol.displayName
                            grants = @($grants | ForEach-Object { [pscustomobject]@{ role = $_.role; state = 'Active'; scope = $_.scope.text } })
                        })
                    continue
                }
                foreach ($tgt in @(Get-GapsioProp $pol 'specificAllowedTargets')) {
                    if (-not $tgt) { continue }
                    $tt = [string](Get-GapsioProp $tgt '@odata.type')
                    $users = @()
                    if ($tt -match 'singleUser') { $users = @(Resolve-GapsioPrincipalInfo -Id ([string]$tgt.userId) -Expanded $null) }
                    elseif ($tt -match 'groupMembers') { $users = @(Get-GapsioGroupUsers -GroupId ([string]$tgt.groupId) | ForEach-Object { [pscustomobject]@{ id = $_.id; upn = $_.userPrincipalName; displayName = $_.displayName } }) }
                    foreach ($u in $users) {
                        foreach ($g in $grants) {
                            $rows.Add((New-GapsioEntitlement -PrincipalId ([string]$u.id) -PrincipalType 'user' -Upn ([string]$u.upn) -DisplayName ([string]$u.displayName) `
                                        -RoleId $g.roleId -Role $g.role -Privileged $g.privileged -PermissionGroups $g.permissionGroups -State 'Requestable' `
                                        -Via "Access package: $($ap.displayName) ($($g.via))" -Assignment $g.assignment -Scope $g.scope -AccessPackageId ([string]$ap.id)))
                        }
                    }
                }
            }
        }
        if ($apGrants.Count -gt 0) {
            $apAssign = Invoke-GapsioGraphSafe -All -Context 'Access package assignments' -Path "identityGovernance/entitlementManagement/assignments?`$filter=state eq 'delivered'&`$expand=target,accessPackage"
            foreach ($as in @($apAssign)) {
                if (-not $as) { continue }
                $apId = [string](Get-GapsioProp (Get-GapsioProp $as 'accessPackage') 'id')
                if (-not $apGrants.ContainsKey($apId)) { continue }
                $tgt = Get-GapsioProp $as 'target'; $oid = [string](Get-GapsioProp $tgt 'objectId')
                if (-not $oid) { continue }
                foreach ($g in $apGrants[$apId]) {
                    $rows.Add((New-GapsioEntitlement -PrincipalId $oid -PrincipalType 'user' -Upn ([string](Get-GapsioProp $tgt 'principalName')) -DisplayName ([string](Get-GapsioProp $tgt 'displayName')) `
                                -RoleId $g.roleId -Role $g.role -Privileged $g.privileged -PermissionGroups $g.permissionGroups -State 'Active' `
                                -Via "Access package: $(Get-GapsioProp (Get-GapsioProp $as 'accessPackage') 'displayName') (assigned, $($g.via))" -Assignment $g.assignment -Scope $g.scope `
                                -End ([string](Get-GapsioProp (Get-GapsioProp (Get-GapsioProp $as 'schedule') 'expiration') 'endDateTime')) -AccessPackageId $apId))
                }
            }
        }
    }
    #endregion

    #region Entra roles that bypass unified RBAC
    $bypass = [System.Collections.Generic.List[object]]::new()
    $entra = @(foreach ($rid in ($script:GapsioEntraBypassRoles.Keys | Sort-Object)) { @((Get-GapsioDirectoryRoleAssignments -RoleId $rid).items) })
    foreach ($a in @($entra)) {
        if (-not $a -or -not $script:GapsioEntraBypassRoles.ContainsKey([string]$a.roleDefinitionId)) { continue }
        $info = $script:GapsioEntraBypassRoles[[string]$a.roleDefinitionId]
        $p = Resolve-GapsioPrincipalInfo -Id ([string]$a.principalId) -Expanded (Get-GapsioProp $a 'principal')
        $targets = if ($p.type -eq 'group') { @(Get-GapsioGroupUsers -GroupId $p.id | ForEach-Object { [pscustomobject]@{ id = $_.id; type = 'user'; upn = $_.userPrincipalName; displayName = $_.displayName } }) } else { @($p) }
        foreach ($t in $targets) {
            $bypass.Add([pscustomobject]@{
                    key = Get-GapsioHash "byp|$($t.id)|$($a.roleDefinitionId)"; fp = Get-GapsioHash $p.type; label = "$($t.displayName): $($info.name) (Entra)"; state = 'Active'
                    principalId = [string]$t.id; principalType = $t.type; upn = $t.upn; displayName = $t.displayName; role = $info.name; level = $info.level
                    via = $(if ($p.type -eq 'group') { "Group: $($p.displayName)" } else { 'direct' }); lastUsed = $null
                })
        }
    }
    #endregion

    #region Usage: portal sign-ins (carried forward) and usage verdict
    $seen = @{}
    $ents = @(foreach ($r in $rows) { if (-not $seen.ContainsKey($r.key)) { $seen[$r.key] = $true; $r } })
    $usage = @{}
    foreach ($pu in @(Get-GapsioProp $prev 'principalUsage')) {
        if (-not $pu) { continue }
        foreach ($prop in $pu.PSObject.Properties) { $v = ConvertTo-GapsioIsoUtc $prop.Value; if ($v) { $usage[[string]$prop.Name] = $v } }
    }
    $fresh = Get-GapsioDefenderPortalUsage -Days $signInDays
    foreach ($k in $fresh.Keys) { if (-not $usage.ContainsKey($k) -or [string]::CompareOrdinal($fresh[$k], $usage[$k]) -gt 0) { $usage[$k] = $fresh[$k] } }

    # Permission usage (response actions, alert triage, audit log): which permission each person actually exercised.
    # An action also counts as use of Defender – people who act through the API never sign in to the portal.
    $audit = Get-GapsioDefenderAuditFacts -Previous $prev
    $permResult = Get-GapsioPermissionUsage -AuditRecords $(if ($audit) { $audit.records } else { $null }) -AuditState $(if ($audit) { $audit.state } else { 'off' }) -Days $signInDays
    $permUsage = @($permResult.rows)
    $lastActByUpn = @{}
    foreach ($u in $permUsage) { if (-not $lastActByUpn.ContainsKey($u.upn) -or [string]::CompareOrdinal($u.last, $lastActByUpn[$u.upn]) -gt 0) { $lastActByUpn[$u.upn] = $u.last } }
    foreach ($r in $ents) {
        $k = ([string]$r.upn).ToLowerInvariant()
        if (-not $k -or -not $lastActByUpn.ContainsKey($k)) { continue }
        $v = ConvertTo-GapsioIsoUtc $lastActByUpn[$k]
        if ($v -and (-not $usage.ContainsKey($r.principalId) -or [string]::CompareOrdinal($v, $usage[$r.principalId]) -gt 0)) { $usage[$r.principalId] = $v }
    }
    $now = [DateTime]::UtcNow
    $observedSince = $now.AddDays(-$signInDays)
    $prevSince = [string](Get-GapsioProp $prev 'usageObservedSince')
    if ($prevSince) { try { $ps = ConvertTo-GapsioUtc $prevSince; if ($ps -lt $observedSince) { $observedSince = $ps } } catch { } }
    $observedDays = [int][math]::Floor(($now - $observedSince).TotalDays)
    $verdict = {
        param($last)
        if ($last) { try { if (($now - (ConvertTo-GapsioUtc $last)).TotalDays -le $unusedDays) { return 'Used' } else { return 'Unused' } } catch { return 'Unknown' } }
        if ($observedDays -ge $unusedDays) { 'Unused' } else { 'Unknown' }
    }
    foreach ($e in $ents) {
        if ($usage.ContainsKey($e.principalId)) { $e.lastUsed = $usage[$e.principalId] }
        $e.usage = & $verdict $e.lastUsed
    }
    foreach ($b in $bypass) { if ($usage.ContainsKey($b.principalId)) { $b.lastUsed = $usage[$b.principalId] } }
    #endregion

    #region Programmatic access and governance
    $apiApps = @(Get-GapsioApiApps)
    $reviews = Get-GapsioAccessReviewCoverage
    $pimRules = @{}
    foreach ($gid in @($groupGrants.Keys)) { if (@($groupGrants[$gid] | Where-Object { $_.privileged }).Count) { $pimRules[$gid] = Get-GapsioPimGroupRules -GroupId $gid } }
    #endregion

    #region Sign-in reality (Conditional Access versus successful sign-ins)
    # Privileged for sign-in reality only: active, tenant-wide assignments of the highly privileged Entra roles
    $privAccounts = (Get-GapsioPrivilegedAccounts).accounts
    $privileged = @{}
    foreach ($k in $privAccounts.Keys) { $privileged[$k] = @($privAccounts[$k].roles) }
    $signInRows = Get-GapsioSignInReality -Days $signInDays -Privileged $privileged
    $signInLog = Get-GapsioSignInLogReality -Days $signInDays -Accounts $privAccounts
    $signIns = @(@($signInRows) + @($signInLog.deviceCode) | Where-Object { $_ } | Sort-Object @{ Expression = { -not $_.privileged } }, kind, @{ Expression = 'signIns'; Descending = $true })
    $privilegedMethods = @($signInLog.privilegedMethods | Where-Object { $_ } | Sort-Object @{ Expression = { @('no', 'unknown', 'nosignin', 'yes').IndexOf([string]$_.phishingResistant) } }, upn)
    #endregion

    #region Permission coverage: held versus used per person and permission
    $byUpn = @{}
    foreach ($u in $permUsage) { if (-not $byUpn.ContainsKey($u.upn)) { $byUpn[$u.upn] = [System.Collections.Generic.List[string]]::new() }; $byUpn[$u.upn].Add($u.permission) }
    foreach ($e in $ents) {
        $k = ([string]$e.upn).ToLowerInvariant()
        $e | Add-Member -NotePropertyName usedPermissions -NotePropertyValue $(if ($k -and $byUpn.ContainsKey($k)) { @($byUpn[$k]) } else { @() }) -Force
    }
    $coverage = @(Get-GapsioPermissionCoverage -Entitlements $ents -Roles @($roles) -Usage $permUsage -Sources $permResult.sources)
    $srcNames = [ordered]@{ actions = 'Response actions'; alerts = 'Alerts'; audit = 'Audit log' }
    $permSources = @($srcNames.Keys | Where-Object { [string](Get-GapsioProp $permResult.sources $_) -eq 'ok' } | ForEach-Object { $srcNames[$_] })
    #endregion

    $findings = @(Get-GapsioAccessFindings -Entitlements $ents -Bypass @($bypass) -UnusedDays $unusedDays) + @(Get-GapsioPermissionUsageFindings -Coverage $coverage -Entitlements $ents -Days $signInDays) + @(Get-GapsioPlatformAccessFindings -ApiApps $apiApps -Reviews $reviews -GroupGrants $groupGrants -PimRules $pimRules) + @(Get-GapsioDefenderAuditFindings -Audit $audit) + @(Get-GapsioSignInFindings -Rows $signIns -Days $signInDays -PrivilegedMethods $privilegedMethods)
    $principals = @($ents | Select-Object -ExpandProperty principalId -Unique)
    $activeEnts = @($ents | Where-Object { $_.state -eq 'Active' })
    $snapshot = [ordered]@{
        module             = 'access'
        version            = (Get-GapsioVersion)
        generatedAt        = $now.ToString('o')
        tenantId           = Get-GapsioSetting -Name 'GAPSIO_TENANT_ID'
        summary            = [ordered]@{
            principals         = $principals.Count
            entitlements       = $ents.Count
            roles              = $roles.Count
            customRoles        = @($roles | Where-Object { -not $_.builtIn }).Count
            active             = $activeEnts.Count
            eligible           = @($ents | Where-Object { $_.state -eq 'Eligible' }).Count
            requestable        = @($ents | Where-Object { $_.state -eq 'Requestable' }).Count
            privilegedActive   = @($activeEnts | Where-Object { $_.privileged -eq $true } | Select-Object -ExpandProperty principalId -Unique).Count
            standingPrivileged = @($activeEnts | Where-Object { $_.privileged -eq $true -and $_.allDataSources } | Select-Object -ExpandProperty principalId -Unique).Count
            unusedActive       = @($activeEnts | Where-Object { $_.usage -eq 'Unused' } | Select-Object -ExpandProperty principalId -Unique).Count
            bypassUsers        = @($bypass | Select-Object -ExpandProperty principalId -Unique).Count
            openAudiences      = $audiences.Count
            roleGrantingGroups = $groupGrants.Count
            apiApps            = $apiApps.Count
            apiAppsHighImpact  = @($apiApps | Where-Object { @($_.highImpact).Count }).Count
            accessReviews      = $(if ($reviews) { $reviews.count } else { $null })
            unusedPermissions  = @($coverage | Where-Object { $_.status -eq 'Unused' -and $_.permissionId -ne 'read' }).Count
            peopleWithUnusedPermissions = @($coverage | Where-Object { $_.status -eq 'Unused' -and $_.permissionId -ne 'read' } | Select-Object -ExpandProperty principalId -Unique).Count
            notMeasurablePermissions    = @($coverage | Where-Object { $_.status -eq 'NotMeasurable' }).Count
            findings           = $findings.Count
        }
        unusedDays         = $unusedDays
        usageObservedSince = $observedSince.ToString('o')
        principalUsage     = [ordered]@{}
        roles              = @($roles)
        bypassRoles        = @($script:GapsioEntraBypassRoles.Keys | Sort-Object | ForEach-Object { [pscustomobject]@{ id = $_; name = $script:GapsioEntraBypassRoles[$_].name; level = $script:GapsioEntraBypassRoles[$_].level } })
        entitlements       = $ents
        bypass             = @($bypass)
        audiences          = @($audiences)
        apiApps            = $apiApps
        auditQuery         = $(if ($audit) { $audit.query } else { $null })
        auditSummary       = $(if ($audit) { $audit.summary } else { $null })
        permissionUsage    = $permUsage
        permissionSources  = @($permSources)
        permissionSourceState = $permResult.sources
        permissionCoverage = $coverage
        signInSummary      = (Get-GapsioSignInSummary -Rows $signInRows -Days $signInDays -Log $signInLog)
        signIns            = $signIns
        privilegedMethods  = $privilegedMethods
        findings           = $findings
        warnings           = @(Get-GapsioWarnings)
    }
    foreach ($k in ($usage.Keys | Sort-Object)) { $snapshot.principalUsage[$k] = $usage[$k] }
    $r = Save-GapsioSnapshot -Module 'access' -Snapshot $snapshot -Collections @('entitlements', 'bypass', 'audiences', 'apiApps', 'privilegedMethods', 'findings') -Started $started
    Write-Information "Gapsio access: done, $($r.changes) change(s), $($r.warnings) warning(s)." -InformationAction Continue
    $r
}
