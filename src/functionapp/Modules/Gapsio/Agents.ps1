# Gapsio Agents: inventory of AI agents and their protection.
#
# Cloud agents (Copilot Studio, Azure AI Foundry, custom) – sources: Microsoft Entra Agent ID, the Agent 365 package catalog
# (Package Management API, v1.0 copilot/admin/catalog/packages; legacy beta agentRegistry as fallback) and Defender AgentsInfo.
# Rated by Conditional Access coverage, separately for the agent identity and the agent user.
# Local agents (e.g. coding assistants and IDE extensions on endpoints) – source: Defender AgentsInfo
# (RawAgentInfo.localAgentMetadata). They run in the signed-in user's context; rated by device and configuration
# (auto-approve, MCP servers, trusted process) and combined with the endpoint module's device state, including the
# Defender runtime protection for AI agents that the assigned policies set for the device.
#
# Conditional Access rules (product documentation, 10/2026):
# - Agent identities are targeted via conditions.clientApplications.includeAgentIdServicePrincipals
#   ('All', object IDs of agent identities or blueprints) or agentIdServicePrincipalFilter (custom security attributes).
# - Agent users are targeted via conditions.users.includeUsers = 'AllAgentIdUsers' or their object ID.
#   Policies for "All users" and group assignments do NOT apply to agent users.
# - A policy for the agent identity does not apply to its agent user and vice versa.
# - With security defaults enabled, Conditional Access is not evaluated at all.

function Get-GapsioGraphListExpand {
    # Load a list with $expand=sponsors; if that fails (older API versions), retry without expand.
    param([string]$Path, [string]$Context)
    $expand = "$Path&`$expand=sponsors(`$select=id,displayName,userPrincipalName)"
    try { return @(Invoke-GapsioGraph -All -Path $expand) } catch { }
    try { return @(Invoke-GapsioGraph -Beta -All -Path $expand) } catch { }
    @(Invoke-GapsioGraphV1First -All -Path $Path -Context $Context)
}

function Get-GapsioAgentDirectory {
    $bp = Invoke-GapsioGraphV1First -All -Context 'Agent identity blueprints (AgentIdentityBlueprint.Read.All)' `
        -Path 'applications/microsoft.graph.agentIdentityBlueprint?$select=id,appId,displayName,createdDateTime,publisherDomain,signInAudience'
    $bpp = Invoke-GapsioGraphV1First -All -Context 'Blueprint principals (AgentIdentityBlueprintPrincipal.Read.All)' `
        -Path 'servicePrincipals/microsoft.graph.agentIdentityBlueprintPrincipal?$select=id,appId,displayName,accountEnabled,appOwnerOrganizationId,createdDateTime'
    # Try including customSecurityAttributes (needs CustomSecAttributeAssignment.Read.All); fall back silently if not granted
    $ids = $null
    try {
        $ids = @(Invoke-GapsioGraph -Beta -All -Path 'servicePrincipals/microsoft.graph.agentIdentity?$select=id,appId,displayName,accountEnabled,agentIdentityBlueprintId,createdByAppId,createdDateTime,disabledByMicrosoftStatus,customSecurityAttributes&$expand=sponsors($select=id,displayName,userPrincipalName)')
    }
    catch { $ids = $null }
    if ($null -eq $ids) {
        $ids = Get-GapsioGraphListExpand -Context 'Agent identities (AgentIdentity.Read.All)' `
            -Path 'servicePrincipals/microsoft.graph.agentIdentity?$select=id,appId,displayName,accountEnabled,agentIdentityBlueprintId,createdByAppId,createdDateTime,disabledByMicrosoftStatus'
    }
    $users = Get-GapsioGraphListExpand -Context 'Agent users' `
        -Path 'users/microsoft.graph.agentUser?$select=id,displayName,userPrincipalName,accountEnabled,identityParentId,createdDateTime'
    [pscustomobject]@{
        Blueprints          = @($bp | Where-Object { $_ })
        BlueprintPrincipals = @($bpp | Where-Object { $_ })
        Identities          = @($ids | Where-Object { $_ })
        Users               = @($users | Where-Object { $_ })
    }
}

$script:GapsioRiskyAgentsStatus = 'Unknown'
function Get-GapsioRiskyAgents {
    <#
    .SYNOPSIS
    Entra ID Protection: risky agents (Dynamic Agent Risk, Graph beta identityProtection/riskyAgents).
    Optional source – degrades quietly when IdentityRiskyUser.Read.All / Entra ID Protection for Agents is not present.
    Returns hashtable agentIdentityId (lowercase) -> @{ riskLevel; riskState; riskDetail; updated }.
    #>
    $map = @{}
    $script:GapsioRiskyAgentsStatus = 'NotAvailable'
    try {
        $rows = @(Invoke-GapsioGraph -Beta -All -Path 'identityProtection/riskyAgents')
        $script:GapsioRiskyAgentsStatus = 'Available'
        foreach ($r in $rows) {
            if (-not $r -or -not $r.id) { continue }
            $map[([string]$r.id).ToLowerInvariant()] = [pscustomobject]@{
                riskLevel  = ([string](Get-GapsioProp $r 'riskLevel')).ToLowerInvariant()
                riskState  = [string](Get-GapsioProp $r 'riskState')
                riskDetail = [string](Get-GapsioProp $r 'riskDetail')
                updated    = [string](Get-GapsioProp $r 'riskLastUpdatedDateTime')
            }
        }
    }
    catch {
        if (-not (Test-GapsioHttpStatus $_ @('403', '404', '400'))) {
            $script:GapsioRiskyAgentsStatus = 'Error'
            Add-GapsioWarning "Risky agents (identityProtection/riskyAgents): $($_.Exception.Message)"
        }
    }
    $map
}

$script:GapsioHighRiskAgentPermPattern = '(?i)(ReadWrite|Write\.|Manage|Send$|\.Send\.|Delete|FullControl|^Directory\.|^RoleManagement\.|^AppRoleAssignment\.|^Policy\.|^Application\.ReadWrite|Privileged)'
$script:GapsioAgentPermissionsStatus = 'Unknown'
function Get-GapsioAgentPermissions {
    <#
    .SYNOPSIS
    Reads appRoleAssignments and oauth2PermissionGrants of agentIdentity service principals to measure their real
    permission blast radius. Optional – degrades quietly if Application.Read.All / Directory.Read.All is not granted.
    Returns hashtable agentIdentityId (lowercase) -> @{ permissions = @(...); highRisk = @(...) }.
    #>
    param([object[]]$Identities)
    $map = @{}
    $script:GapsioAgentPermissionsStatus = 'NotAvailable'
    $list = @($Identities | Where-Object { $_ -and $_.id })
    if (-not $list.Count) { return $map }

    # Resolve Microsoft Graph appRole GUIDs -> permission names once per run
    $roleNames = @{}
    try {
        $gsp = @(Invoke-GapsioGraph -Path "servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,appRoles")
        foreach ($sp in $gsp) {
            foreach ($ar in @(Get-GapsioProp $sp 'appRoles')) {
                if ($ar -and $ar.id -and $ar.value) { $roleNames[([string]$ar.id).ToLowerInvariant()] = [string]$ar.value }
            }
        }
    }
    catch { }

    $anyOk = $false
    foreach ($i in $list) {
        $id = [string]$i.id
        $perms = [System.Collections.Generic.List[object]]::new()
        try {
            $aras = @(Invoke-GapsioGraph -All -Path "servicePrincipals/$id/appRoleAssignments?`$select=appRoleId,resourceDisplayName,resourceId")
            $anyOk = $true
            foreach ($a in $aras) {
                if (-not $a) { continue }
                $rid = ([string](Get-GapsioProp $a 'appRoleId')).ToLowerInvariant()
                $name = if ($rid -and $roleNames.ContainsKey($rid)) { $roleNames[$rid] } elseif ($rid -and $rid -ne '00000000-0000-0000-0000-000000000000') { $rid } else { continue }
                $res = [string](Get-GapsioProp $a 'resourceDisplayName')
                $perms.Add([pscustomobject]@{ permission = $name; resource = $res; kind = 'Application'; highRisk = [bool]($name -match $script:GapsioHighRiskAgentPermPattern) })
            }
        }
        catch {
            if (Test-GapsioHttpStatus $_ @('403')) { break }
        }
        try {
            $grants = @(Invoke-GapsioGraph -All -Path "servicePrincipals/$id/oauth2PermissionGrants?`$select=scope,consentType,resourceId")
            $anyOk = $true
            foreach ($g in $grants) {
                if (-not $g) { continue }
                foreach ($sc in (@(([string](Get-GapsioProp $g 'scope')) -split '\s+') | Where-Object { $_ })) {
                    $perms.Add([pscustomobject]@{ permission = $sc; resource = $(if ([string]$g.consentType -eq 'AllPrincipals') { 'Admin consent' } else { 'Delegated' }); kind = 'Delegated'; highRisk = [bool]($sc -match $script:GapsioHighRiskAgentPermPattern) })
                }
            }
        }
        catch { }
        if ($perms.Count) {
            $hr = @($perms | Where-Object { $_.highRisk } | ForEach-Object { $_.permission } | Sort-Object -Unique)
            $map[$id.ToLowerInvariant()] = [pscustomobject]@{ permissions = @($perms); highRisk = $hr }
        }
    }
    if ($anyOk) { $script:GapsioAgentPermissionsStatus = 'Available' }
    $map
}

function Test-GapsioCustomAttributeRule {
    <#
    .SYNOPSIS
    Evaluates a Microsoft Entra Conditional Access customSecurityAttributes filter rule against an agent's resolved
    customSecurityAttributes object. Supports -eq, -ne, -in, -notin, -startsWith, -contains with -and / -or.
    Returns $true, $false, or $null when attributes are missing or the expression uses unsupported syntax.
    #>
    param([string]$Rule, $Attributes)
    if (-not $Rule -or $null -eq $Attributes) { return $null }
    $getVal = {
        param([string]$Set, [string]$Attr)
        $sObj = Get-GapsioProp $Attributes $Set
        if ($null -eq $sObj) { return $null }
        Get-GapsioProp $sObj $Attr
    }
    $evalAtom = {
        param([string]$Expr)
        $e = $Expr.Trim().Trim('(', ')').Trim()
        # Matches: servicePrincipal.customSecurityAttributes.<Set>.<Attr> or CustomSecurityAttribute.<Set>.<Attr> -<op> <rhs>
        if ($e -notmatch '^(?:servicePrincipal\.customSecurityAttributes|CustomSecurityAttribute)\.([A-Za-z0-9_]+)\.([A-Za-z0-9_]+)\s+-(eq|ne|in|notin|startsWith|contains)\s+(.+)$') { return $null }
        $set = $Matches[1]; $attr = $Matches[2]; $op = $Matches[3].ToLowerInvariant(); $rhsRaw = $Matches[4].Trim()
        $actual = & $getVal $set $attr
        $actualList = if ($null -eq $actual) { @() } elseif ($actual -is [System.Array]) { @($actual | ForEach-Object { [string]$_ }) } else { @([string]$actual) }
        if ($op -in 'in', 'notin') {
            $items = @([regex]::Matches($rhsRaw, '"([^"]*)"|''([^'']*)''') | ForEach-Object { if ($_.Groups[1].Success) { $_.Groups[1].Value } else { $_.Groups[2].Value } })
            if (-not $items.Count) { return $null }
            $hit = @($actualList | Where-Object { $v = $_; @($items | Where-Object { $_ -ieq $v }).Count -gt 0 }).Count -gt 0
            return $(if ($op -eq 'in') { $hit } else { -not $hit })
        }
        $rhs = if ($rhsRaw -match '^"(.*)"$' -or $rhsRaw -match "^'(.*)'$") { $Matches[1] } else { $rhsRaw }
        switch ($op) {
            'eq' { return (@($actualList | Where-Object { $_ -ieq $rhs }).Count -gt 0) }
            'ne' { return (@($actualList | Where-Object { $_ -ieq $rhs }).Count -eq 0) }
            'startswith' { return (@($actualList | Where-Object { $_.StartsWith($rhs, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) }
            'contains' { return (@($actualList | Where-Object { $_.IndexOf($rhs, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0) }
        }
        $null
    }
    # Split top-level -or groups, then -and clauses inside each group
    $orParts = @($Rule -split '\s+-or\s+')
    $anyUnknown = $false
    foreach ($op in $orParts) {
        $andParts = @($op -split '\s+-and\s+')
        $allTrue = $true; $groupUnknown = $false
        foreach ($ap in $andParts) {
            $r = & $evalAtom $ap
            if ($null -eq $r) { $groupUnknown = $true; $allTrue = $false }
            elseif (-not $r) { $allTrue = $false; $groupUnknown = $false; break }
        }
        if ($allTrue -and -not $groupUnknown) { return $true }
        if ($groupUnknown) { $anyUnknown = $true }
    }
    if ($anyUnknown) { return $null }
    $false
}

function Get-GapsioAgentPlatformCategory {
    # Classifies an agent's platform into Local, Microsoft, or ThirdParty (for Ignite 2026 connected platforms breakdown).
    # Agent 365 connects third-party platforms (Salesforce Agentforce, AWS Bedrock AgentCore, Google Vertex AI, Databricks,
    # Snowflake, Anthropic, OpenAI, Oracle, SAP, ServiceNow, UiPath …); they are checked first because some of them are
    # hosted on or integrate with Azure and would otherwise match a Microsoft keyword.
    param([string]$Platform, [string]$AgentType)
    if ($AgentType -eq 'Local') { return 'Local' }
    $p = ([string]$Platform).ToLowerInvariant()
    if ($p -match $script:GapsioThirdPartyAgentPlatformPattern) { return 'ThirdParty' }
    if (-not $p -or $p -match 'microsoft|copilot|foundry|azure|entra|sharepoint|teams|m365|autopilot|office|power|dynamics|fabric') { return 'Microsoft' }
    'ThirdParty'
}
$script:GapsioThirdPartyAgentPlatformPattern = 'agentforce|salesforce|bedrock|agentcore|aws|amazon|vertex|google|databricks|snowflake|anthropic|openai|oracle|\bsap\b|joule|servicenow|uipath|workday|zendesk|atlassian|slack'

$script:GapsioAgentActivityStatus = 'Unknown'
function Get-GapsioAgentActivity {
    <#
    .SYNOPSIS
    Tracks the last recorded sign-in date of agent identities and agent users using Entra sign-in logs (optional,
    AuditLog.Read.All) and carries forward state/agent-activity.json across runs so the window grows beyond 30 days.
    Returns hashtable id (lowercase) -> ISO timestamp string.
    #>
    param([object[]]$Identities, [object[]]$Users)
    $script:GapsioAgentActivityStatus = 'NotAvailable'
    $seen = @{}
    try {
        $prev = Get-GapsioBlob -Container 'state' -Name 'agent-activity.json'
        if ($prev) {
            foreach ($p in $prev.PSObject.Properties) { if ($p.Name -and $p.Value) { $seen[$p.Name.ToLowerInvariant()] = [string]$p.Value } }
        }
    }
    catch { }
    $ids = @($Identities | Where-Object { $_ -and $_.id } | ForEach-Object { ([string]$_.id).ToLowerInvariant() })
    $uids = @($Users | Where-Object { $_ -and $_.id } | ForEach-Object { ([string]$_.id).ToLowerInvariant() })
    if (-not $ids.Count -and -not $uids.Count) { return $seen }
    $since = [DateTime]::UtcNow.AddDays(-30).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $updated = $false
    try {
        $logs = @(Invoke-GapsioGraph -Beta -All -Path "auditLogs/signIns?`$filter=createdDateTime ge $since and (signInEventTypes/any(t:t eq 'servicePrincipal') or signInEventTypes/any(t:t eq 'nonInteractiveUser'))&`$select=servicePrincipalId,userId,createdDateTime&`$top=500")
        $script:GapsioAgentActivityStatus = 'Available'
        foreach ($l in $logs) {
            if (-not $l) { continue }
            $ts = [string](Get-GapsioProp $l 'createdDateTime')
            if (-not $ts) { continue }
            foreach ($k in @(([string](Get-GapsioProp $l 'servicePrincipalId')).ToLowerInvariant(), ([string](Get-GapsioProp $l 'userId')).ToLowerInvariant())) {
                if (-not $k) { continue }
                if ($ids -contains $k -or $uids -contains $k) {
                    if (-not $seen.ContainsKey($k) -or $ts -gt $seen[$k]) { $seen[$k] = $ts; $updated = $true }
                }
            }
        }
    }
    catch {
        if (-not (Test-GapsioHttpStatus $_ @('403', '404', '400'))) {
            $script:GapsioAgentActivityStatus = 'Error'
            Add-GapsioWarning "Agent sign-in activity (AuditLog.Read.All): $($_.Exception.Message)"
        }
    }
    if ($updated) {
        try { Set-GapsioBlob -Container 'state' -Name 'agent-activity.json' -Object $seen } catch { }
    }
    $seen
}

function Get-GapsioMcpInventory {
    <#
    .SYNOPSIS
    Aggregates all MCP servers across cloud and local agents into a single governance view (Tools Registry style):
    how many agents and devices use each server, whether it is unpinned, remote, external or unencrypted (HTTP).
    #>
    param([object[]]$Agents)
    $byKey = [ordered]@{}
    foreach ($a in @($Agents | Where-Object { $_ })) {
        foreach ($m in @(Get-GapsioProp $a 'mcpServers')) {
            if (-not $m) { continue }
            $kind = if ([string](Get-GapsioProp $m 'kind')) { ([string]$m.kind).ToLowerInvariant() } else { 'remote' }
            $name = [string](Get-GapsioProp $m 'name')
            $cmd = [string](Get-GapsioProp $m 'command')
            $ep = [string](Get-GapsioProp $m 'endpoint')
            if (-not $name) { $name = if ($ep) { $ep } else { $cmd } }
            if (-not $name) { continue }
            $k = "$kind|$($name.ToLowerInvariant())|$($ep.ToLowerInvariant())|$($cmd.ToLowerInvariant())"
            if (-not $byKey.Contains($k)) {
                $unenc = [bool]($ep -and $ep -match '^http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])')
                $ext = [bool]($ep -and $ep -match '^https?://' -and $ep -notmatch '^https?://(localhost\b|127\.0\.0\.1\b|\[::1\]|[^/]+\.(local|internal|corp)\b)')
                $byKey[$k] = [ordered]@{
                    key         = Get-GapsioHash "mcp|$k"
                    name        = $name
                    kind        = $kind
                    command     = $(if ($cmd) { $cmd } else { $null })
                    endpoint    = $(if ($ep) { $ep } else { $null })
                    unpinned    = [bool](Get-GapsioProp $m 'unpinned')
                    unencrypted = $unenc
                    external    = $ext
                    agents      = [System.Collections.Generic.HashSet[string]]::new()
                    devices     = [System.Collections.Generic.HashSet[string]]::new()
                }
            }
            $row = $byKey[$k]
            if ([bool](Get-GapsioProp $m 'unpinned')) { $row.unpinned = $true }
            if ($a.name) { [void]$row.agents.Add([string]$a.name) }
            if ($a.device -and $a.device.name) { [void]$row.devices.Add([string]$a.device.name) }
        }
    }
    $out = foreach ($r in $byKey.Values) {
        $agList = @($r.agents | Sort-Object)
        $devList = @($r.devices | Sort-Object)
        $flags = @()
        if ($r.unencrypted) { $flags += 'unencrypted' }
        if ($r.unpinned) { $flags += 'unpinned' }
        if ($r.external) { $flags += 'external' }
        [pscustomobject]@{
            key         = $r.key
            fp          = Get-GapsioHash "$($r.kind)|$($r.name)|$($r.unpinned)|$($r.unencrypted)|$($agList.Count)|$($devList.Count)"
            label       = New-GapsioText "MCP server $($r.name)" "MCP-Server $($r.name)"
            state       = "$($r.kind); $($agList.Count) agent(s)$(if ($flags.Count) { '; ' + ($flags -join ', ') })"
            name        = $r.name
            kind        = $r.kind
            command     = $r.command
            endpoint    = $r.endpoint
            unpinned    = $r.unpinned
            unencrypted = $r.unencrypted
            external    = $r.external
            agentCount  = $agList.Count
            deviceCount = $devList.Count
            agents      = @($agList | Select-Object -First 15)
            devices     = @($devList | Select-Object -First 15)
        }
    }
    @($out | Sort-Object @{ Expression = { $_.unencrypted }; Descending = $true }, @{ Expression = { $_.unpinned }; Descending = $true }, @{ Expression = { $_.agentCount }; Descending = $true }, name)
}

$script:GapsioAgentRegistryStatus = 'Unknown'
$script:GapsioAgentRegistrySource = $null
$script:GapsioAgentRegistryNote = $null

function Test-GapsioHttpStatus {
    param($ErrorRecord, [string[]]$Status)
    $s = [string]$ErrorRecord.Exception.Data['Status']
    if ($s -and $Status -contains $s) { return $true }
    foreach ($x in $Status) { if ($ErrorRecord.Exception.Message -match "\b$x\b") { return $true } }
    $false
}

function ConvertFrom-GapsioAgentPackage {
    <#
    .SYNOPSIS
    Normalises a copilotPackage (Agent 365 Package Management API) into the shape the inventory expects from the
    legacy registry: id, displayName, agentIdentityId, originatingStore, ownerIds, createdDateTime, plus package details.
    #>
    param($Package)
    $owner = [string](Get-GapsioProp $Package 'ownerId')
    [pscustomobject]@{
        gapsioSource         = 'Agent365Packages'
        id               = [string](Get-GapsioProp $Package 'id')
        displayName      = [string](Get-GapsioProp $Package 'displayName')
        agentIdentityId  = [string](Get-GapsioProp $Package 'agentIdentityId')
        agentIdentityBlueprintId = $null
        agentUserId      = $null
        sourceAgentId    = [string](Get-GapsioProp $Package 'manifestId')
        appId            = [string](Get-GapsioProp $Package 'appId')
        originatingStore = $(if ([string](Get-GapsioProp $Package 'platform')) { [string](Get-GapsioProp $Package 'platform') } else { [string](Get-GapsioProp $Package 'type') })
        publisher        = [string](Get-GapsioProp $Package 'publisher')
        ownerIds         = @(@($owner) | Where-Object { $_ })
        createdDateTime  = [string](Get-GapsioProp $Package 'lastModifiedDateTime')
        packageType      = [string](Get-GapsioProp $Package 'type')
        elementTypes     = @(@(Get-GapsioProp $Package 'elementTypes') | Where-Object { $_ } | ForEach-Object { [string]$_ })
        supportedHosts   = @(@(Get-GapsioProp $Package 'supportedHosts') | Where-Object { $_ } | ForEach-Object { [string]$_ })
        isBlocked        = [bool](Get-GapsioProp $Package 'isBlocked')
        availableTo      = [string](Get-GapsioProp $Package 'availableTo')
        deployedTo       = [string](Get-GapsioProp $Package 'deployedTo')
    }
}

function Test-GapsioAgentPackageIsAgent {
    # Package catalog also lists Office add-ins and Teams apps; keep agents only.
    param($Package)
    $hosts = @(@(Get-GapsioProp $Package 'supportedHosts') | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $els = @(@(Get-GapsioProp $Package 'elementTypes') | ForEach-Object { ([string]$_).ToLowerInvariant() })
    if ($hosts -contains 'copilot') { return $true }
    foreach ($e in $els) { if ($e -match 'agent|bot') { return $true } }
    [bool][string](Get-GapsioProp $Package 'agentIdentityId')
}

function Get-GapsioAgentPackages {
    <#
    .SYNOPSIS
    Agent 365 Package Management API (Graph v1.0, CopilotPackages.Read.All, needs an Agent 365 licence).
    Server-side filter for agents (supportedHosts contains Copilot); falls back to the unfiltered list with a
    client-side filter if the filter is rejected.
    #>
    $base = 'copilot/admin/catalog/packages'
    $list = $null
    try { $list = @(Invoke-GapsioGraph -All -Path "$base`?`$filter=supportedHosts/any(h:h eq 'Copilot')" | Where-Object { $_ }) }
    catch {
        if (Test-GapsioHttpStatus $_ @('400')) { $list = @(Invoke-GapsioGraph -All -Path $base | Where-Object { $_ -and (Test-GapsioAgentPackageIsAgent $_) }) }
        else { throw }
    }
    @($list | ForEach-Object { ConvertFrom-GapsioAgentPackage $_ })
}

function Add-GapsioPackageDetails {
    # Copies package-level details (Agent 365 Package Management API) onto an inventory entry; no-op for legacy registry rows.
    param($Agent, $Row)
    if ([string](Get-GapsioProp $Row 'gapsioSource') -ne 'Agent365Packages') { return }
    $Agent.publisher = [string](Get-GapsioProp $Row 'publisher')
    $Agent.blocked = [bool](Get-GapsioProp $Row 'isBlocked')
    $Agent.availableTo = [string](Get-GapsioProp $Row 'availableTo')
    $Agent.deployedTo = [string](Get-GapsioProp $Row 'deployedTo')
    if (-not $Agent.agentAppId -and [string](Get-GapsioProp $Row 'appId')) { $Agent.agentAppId = [string](Get-GapsioProp $Row 'appId') }
}

function Get-GapsioAgentRegistry {
    <#
    .SYNOPSIS
    Agent inventory from Microsoft Agent 365. Order:
      1. Agent 365 Package Management API (v1.0 copilot/admin/catalog/packages, CopilotPackages.Read.All) – the
         successor API. 403 = permission not granted or no Agent 365 licence, 404 = not available: both fall through.
      2. Legacy registry (beta agentRegistry/agentInstances, AgentInstance.Read.All), retired from May 2026.
    Both are optional sources: if neither exists the status is NotAvailable (a note, not a warning) – that includes
    server errors of the retired legacy registry. Any other error on the last attempted source is a warning.
    #>
    $script:GapsioAgentRegistrySource = $null; $script:GapsioAgentRegistryNote = $null
    try {
        $r = Get-GapsioAgentPackages
        $script:GapsioAgentRegistryStatus = 'Available'; $script:GapsioAgentRegistrySource = 'Agent365Packages'
        return @($r)
    }
    catch {
        $msg = $_.Exception.Message
        if (Test-GapsioHttpStatus $_ @('403')) { $script:GapsioAgentRegistryNote = 'Agent 365 Package Management API: CopilotPackages.Read.All not granted or no Agent 365 licence' }
        elseif (Test-GapsioHttpStatus $_ @('404')) { $script:GapsioAgentRegistryNote = 'Agent 365 Package Management API not available in this tenant' }
        else { $script:GapsioAgentRegistryNote = "Agent 365 Package Management API: $msg" }
    }
    try {
        $r = @(Invoke-GapsioGraph -Beta -All -Path 'agentRegistry/agentInstances' | Where-Object { $_ })
        $script:GapsioAgentRegistryStatus = 'Available'; $script:GapsioAgentRegistrySource = 'AgentRegistry'
        return $r
    }
    catch {
        # The legacy registry is retired: "not found" and server errors there mean it is gone, not that something is wrong
        if (Test-GapsioHttpStatus $_ @('404', '410', '500', '502', '503', '504')) { $script:GapsioAgentRegistryStatus = 'NotAvailable' }
        else { $script:GapsioAgentRegistryStatus = 'Error'; Add-GapsioWarning "Agent 365 registry (AgentInstance.Read.All): $($_.Exception.Message)" }
        return @()
    }
}

function Get-GapsioAgentsInfo {
    <#
    .SYNOPSIS
    Defender XDR Advanced Hunting: AgentsInfo (Copilot Studio, Foundry, Agent 365, local agents on endpoints, ...).
    .NOTES
    Column names follow the documented schema (learn.microsoft.com/defender-xdr/advanced-hunting-agentsinfo-table) and
    the names real tenants use where they differ (Name, Description, EntraAgentID, EntraBlueprintID):
    AgentId, AgentName, Platform, AgentDescription, Version, SourceAgentId, EntraAgentId, EntraBlueprintId, PublishedStatus,
    LifecycleStatus, Availability, CreatedDateTime, LastPublishedDateTime, LastUpdatedDateTime, InstanceCount, Model and the
    dynamic columns Owners, SharedWith, Permissions, Guardrails, Endpoints, McpServers, ConnectedAgents, DeclaredTools,
    DeclaredDataSources, Channels, RawAgentInfo. KQL column names are case-sensitive.
    The inner structure of the dynamic columns is NOT documented; they are passed through as JSON text and evaluated
    defensively in PowerShell (counts, obvious flags). RawAgentInfo.localAgentMetadata (local agents on endpoints) is
    not documented either – treated as optional.
    #>
    if (-not (Test-GapsioFeature -Name 'hunting')) { return @() }
    # The table is in preview and its real columns differ from the schema reference: tenants have Name, Description,
    # EntraAgentID and EntraBlueprintID where the reference says AgentName, AgentDescription, EntraAgentId and
    # EntraBlueprintId (KQL is case-sensitive). The projection is therefore built from the columns the tenant's table
    # really has; a column that exists under neither name gives an empty value and one notice.
    $strings = @('Platform', 'AgentDescription', 'Version', 'EntraAgentId', 'EntraBlueprintId', 'SourceAgentId', 'PublishedStatus', 'LifecycleStatus', 'Availability', 'Model')
    $dynamics = @('Owners', 'SharedWith', 'Permissions', 'Guardrails', 'Endpoints', 'ConnectedAgents', 'DeclaredTools', 'DeclaredDataSources', 'Channels', 'McpServers')
    $dates = @('CreatedDateTime', 'LastUpdatedDateTime', 'LastPublishedDateTime')
    $alternates = @{ AgentName = @('AgentName', 'Name'); AgentDescription = @('AgentDescription', 'Description'); EntraAgentId = @('EntraAgentId', 'EntraAgentID'); EntraBlueprintId = @('EntraBlueprintId', 'EntraBlueprintID') }
    $documented = @('AgentId', 'AgentName') + $strings + @('InstanceCount') + $dates + $dynamics + @('RawAgentInfo')
    $have = @()
    try { $have = @(Invoke-GapsioHunting -Query "AgentsInfo`n| getschema`n| project ColumnName" | ForEach-Object { [string](Get-GapsioProp $_ 'ColumnName') } | Where-Object { $_ }) }
    catch { $have = @() }   # no table, or no schema: the query below reports it
    $known = $have.Count -gt 0
    if (-not $known) { $have = $documented }
    # Column of the tenant's table for a documented column name (case-sensitive), or $null
    $pick = { param($n) @($(if ($alternates.ContainsKey($n)) { $alternates[$n] } else { @($n) }) | Where-Object { $have -ccontains $_ })[0] }
    if (-not (& $pick 'AgentId')) { Add-GapsioWarning "Advanced Hunting AgentsInfo: the table in this tenant has no AgentId column – the Defender agent inventory is skipped. Columns present: $(($have | Select-Object -First 60) -join ', ')."; return @() }
    $missing = @($documented | Where-Object { -not (& $pick $_) })
    if ($missing.Count) { Add-GapsioWarning "Advanced Hunting AgentsInfo: the table in this tenant has no column(s) $($missing -join ', ') – these values stay empty. Columns present: $(($have | Select-Object -First 60) -join ', ')." }
    $empty = '""'   # KQL empty string – kept in a variable because "" inside an expandable PowerShell string is one quote
    $text = { param($n) $c = & $pick $n; if ($c) { "tostring($c)" } else { $empty } }
    $raw = & $pick 'RawAgentInfo'
    $project = @('AgentId = tostring(AgentId)', "Name = $(& $text 'AgentName')")
    foreach ($c in $strings) { $project += "$(if ($c -eq 'AgentDescription') { 'Description' } else { $c }) = $(& $text $c)" }
    $project += "InstanceCount = $(if (& $pick 'InstanceCount') { 'InstanceCount' } else { 'long(null)' })"
    foreach ($c in $dates) { $project += "$c = $(if (& $pick $c) { $c } else { 'datetime(null)' })" }
    foreach ($c in $dynamics) { $project += "$c = $(& $text $c)" }
    $project += "RawMcpServers = $(if ($raw) { 'tostring(RawAgentInfo.mcpServers)' } else { $empty })"
    $project += "IsLocal = isnotempty(m)$(if (& $pick 'Platform') { ' or Platform has "Local"' })"
    $project += 'Vendor = tostring(m.vendor)', 'LocalDeviceId = tostring(m.machineId)', 'LocalDeviceName = tostring(m.deviceName)', 'LocalOs = tostring(m.osPlatform)',
    'LocalUser = tostring(m.upn)', 'LocalAadDeviceId = tostring(m.aadDeviceId)', 'LocalAccountName = tostring(m.accountName)', 'LocalAccountDomain = tostring(m.accountDomain)', 'AutoApprove = tostring(m.autoApprove)', 'TrustedProcess = tostring(m.trustedProcess)', 'Process = tostring(m.relatedProcess)', 'LocalMcps = tostring(m.localMcps)'
    $q = "AgentsInfo`n| summarize arg_max(Timestamp, *) by AgentId`n| extend m = $(if ($raw) { 'RawAgentInfo.localAgentMetadata' } else { 'dynamic(null)' })`n| project $($project -join ', ')"
    @(Invoke-GapsioHuntingSafe -Query $q -Context 'Advanced Hunting AgentsInfo' -ShardColumn 'AgentId' | Where-Object { $_ })
}

function Get-GapsioJsonCount {
    <#
    .SYNOPSIS
    Number of entries in a dynamic AgentsInfo column passed as JSON text.
    Returns $null when the value is unknown (null/empty text), the element count for arrays, and for objects the number
    of keys (0 for {}), so that "explicitly empty" can be told apart from "not provided".
    #>
    param([string]$Text)
    if (-not $Text -or $Text -eq 'null') { return $null }
    $v = $null
    try { $v = $Text | ConvertFrom-Json -Depth 10 -NoEnumerate } catch { return $null }
    if ($null -eq $v) { return $null }
    if ($v -is [System.Array]) { return @($v).Count }
    if ($v -is [string]) { return $(if ($v) { 1 } else { 0 }) }
    @($v.PSObject.Properties).Count
}

function Get-GapsioJsonNames {
    # Display names from a dynamic list (strings or objects with displayName/userPrincipalName/name/id).
    param([string]$Text)
    $out = foreach ($e in (ConvertFrom-GapsioJsonSafe $Text)) {
        if ($null -eq $e) { continue }
        if ($e -is [string]) { $e; continue }
        $n = [string](Get-GapsioProp $e 'displayName'); $u = [string](Get-GapsioProp $e 'userPrincipalName')
        if ($u -and $n) { "$n ($u)" } elseif ($u) { $u } elseif ($n) { $n }
        else { $s = [string](Get-GapsioProp $e 'name'); if ($s) { $s } else { [string](Get-GapsioProp $e 'id') } }
    }
    @($out | Where-Object { $_ })
}

function Get-GapsioAgentEndpoints {
    # Endpoints of an agent (URL, transport, external connectivity flag). Property names inside the dynamic value are not
    # documented, so url/transport/external are looked up by name pattern.
    param([string]$Text)
    $out = foreach ($e in (ConvertFrom-GapsioJsonSafe $Text)) {
        if ($null -eq $e) { continue }
        if ($e -is [string]) { [pscustomobject]@{ url = $e; transport = $null; external = $null }; continue }
        $url = $null; $transport = $null; $external = $null
        foreach ($p in $e.PSObject.Properties) {
            if ($p.Name -match '^(url|uri|endpoint|address)$' -and -not $url) { $url = [string]$p.Value }
            elseif ($p.Name -match 'transport|protocol' -and -not $transport) { $transport = [string]$p.Value }
            elseif ($p.Name -match 'external|public|internet' -and $null -eq $external) { $external = ([string]$p.Value) -match '^(true|1|yes)$' }
        }
        [pscustomobject]@{ url = $url; transport = $transport; external = $external }
    }
    @($out)
}

function Get-GapsioCaPolicies {
    # Read is $false when the policies could not be read (a warning was logged) – an empty list is then not "no policies".
    $warnBefore = @(Get-GapsioWarnings).Count
    $pol = Invoke-GapsioGraphV1First -All -Context 'Conditional Access policies (Policy.Read.All)' -Path 'identity/conditionalAccess/policies'
    $sd = $null
    try { $sd = Invoke-GapsioGraph -Path 'policies/identitySecurityDefaultsEnforcementPolicy' } catch { }
    [pscustomobject]@{ Policies = @($pol | Where-Object { $_ }); SecurityDefaults = [bool](Get-GapsioProp $sd 'isEnabled'); Read = ($null -ne $pol -or @(Get-GapsioWarnings).Count -eq $warnBefore) }
}

function Get-GapsioCaControls {
    # Grant controls as codes (block, mfa, compliantDevice, ...) plus operator and agent risk levels; the portal renders them.
    param($Policy)
    $g = Get-GapsioProp $Policy 'grantControls'
    [pscustomobject]@{
        controls   = @(@(Get-GapsioProp $g 'builtInControls') | Where-Object { $_ } | ForEach-Object { [string]$_ })
        operator   = [string](Get-GapsioProp $g 'operator')
        riskLevels = @(@(Get-GapsioProp (Get-GapsioProp $Policy 'conditions') 'agentIdRiskLevels') | Where-Object { $_ } | ForEach-Object { [string]$_ })
    }
}

function Test-GapsioCaAgentScope {
    <#
    .SYNOPSIS
    Checks whether a CA policy covers a subject.
      -Kind Identity: subject IDs = agent identity, blueprint (object ID / app ID), blueprint principal
      -Kind User:     subject IDs = agent user
    Returns $null (not affected) or an object with applies/excluded/uncertain/via/filter.
    via codes: AllAgentIdentities, Direct, Blueprint, AttributeFilter, AllAgentUsers
    When -CustomAttributes is provided, agentIdServicePrincipalFilter rules are evaluated directly instead of staying uncertain.
    #>
    param($Policy, [ValidateSet('Identity', 'User')][string]$Kind, [string[]]$Ids, [string]$DirectId, $CustomAttributes = $null)
    $c = Get-GapsioProp $Policy 'conditions'
    $idSet = @($Ids | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    if ($Kind -eq 'Identity') {
        $ca = Get-GapsioProp $c 'clientApplications'
        if (-not $ca) { return $null }
        $inc = @(@(Get-GapsioProp $ca 'includeAgentIdServicePrincipals') | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        $exc = @(@(Get-GapsioProp $ca 'excludeAgentIdServicePrincipals') | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        $flt = Get-GapsioProp $ca 'agentIdServicePrincipalFilter'
        $rule = [string](Get-GapsioProp $flt 'rule'); $mode = [string](Get-GapsioProp $flt 'mode')
        $via = $null
        if ($inc -contains 'all') { $via = 'AllAgentIdentities' }
        elseif ($DirectId -and $inc -contains $DirectId.ToLowerInvariant()) { $via = 'Direct' }
        elseif (@($inc | Where-Object { $idSet -contains $_ }).Count) { $via = 'Blueprint' }
        $excluded = @($exc | Where-Object { $idSet -contains $_ }).Count -gt 0
        if ($rule) {
            $attrMatch = Test-GapsioCustomAttributeRule -Rule $rule -Attributes $CustomAttributes
            if ($mode -ne 'exclude') {
                if ($attrMatch -eq $true) { return [pscustomobject]@{ applies = (-not $excluded); excluded = $excluded; uncertain = $false; via = 'AttributeFilter'; filter = $rule } }
                if (-not $via) {
                    if ($attrMatch -eq $false) { return $null }
                    return [pscustomobject]@{ applies = $false; excluded = $false; uncertain = $true; via = 'AttributeFilter'; filter = $rule }
                }
            }
            else {
                if (-not $via) { return $null }
                if ($attrMatch -eq $true) { return [pscustomobject]@{ applies = $false; excluded = $true; uncertain = $false; via = $via; filter = $rule } }
                if ($attrMatch -eq $false) { return [pscustomobject]@{ applies = (-not $excluded); excluded = $excluded; uncertain = $false; via = $via; filter = $null } }
                return [pscustomobject]@{ applies = (-not $excluded); excluded = $excluded; uncertain = $true; via = $via; filter = $rule }
            }
        }
        if (-not $via) { return $null }
        return [pscustomobject]@{ applies = (-not $excluded); excluded = $excluded; uncertain = $false; via = $via; filter = $null }
    }
    $u = Get-GapsioProp $c 'users'
    if (-not $u) { return $null }
    $inc = @(@(Get-GapsioProp $u 'includeUsers') | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $exc = @(@(Get-GapsioProp $u 'excludeUsers') | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $via = $null
    if ($inc -contains 'allagentidusers') { $via = 'AllAgentUsers' }
    elseif (@($inc | Where-Object { $idSet -contains $_ }).Count) { $via = 'Direct' }
    if (-not $via) { return $null }
    $excluded = @($exc | Where-Object { $idSet -contains $_ }).Count -gt 0
    [pscustomobject]@{ applies = (-not $excluded); excluded = $excluded; uncertain = $false; via = $via; filter = $null }
}

function Get-GapsioAgentCaCoverage {
    # Status codes: Protected, ReportOnly, Excluded, Unclear, NotCovered, SecurityDefaults
    param([object[]]$Policies, [ValidateSet('Identity', 'User')][string]$Kind, [string[]]$Ids, [string]$DirectId, [bool]$SecurityDefaults, $CustomAttributes = $null)
    $hits = foreach ($p in @($Policies)) {
        $state = [string](Get-GapsioProp $p 'state')
        if ($state -eq 'disabled') { continue }
        $r = Test-GapsioCaAgentScope -Policy $p -Kind $Kind -Ids $Ids -DirectId $DirectId -CustomAttributes $CustomAttributes
        if (-not $r) { continue }
        $ctl = Get-GapsioCaControls -Policy $p
        [pscustomobject]@{
            id = [string]$p.id; name = [string]$p.displayName
            state = $(if ($state -eq 'enabled') { 'Enabled' } else { 'ReportOnly' })
            via = $r.via; filter = $r.filter; applies = $r.applies; excluded = $r.excluded; uncertain = $r.uncertain
            controls = $ctl.controls; operator = $ctl.operator; riskLevels = $ctl.riskLevels
        }
    }
    $hits = @($hits)
    $status = if ($SecurityDefaults) { 'SecurityDefaults' }
    elseif (@($hits | Where-Object { $_.applies -and $_.state -eq 'Enabled' }).Count) { 'Protected' }
    elseif (@($hits | Where-Object { $_.applies }).Count) { 'ReportOnly' }
    elseif (@($hits | Where-Object { $_.excluded -and $_.state -eq 'Enabled' }).Count) { 'Excluded' }
    elseif (@($hits | Where-Object { $_.uncertain }).Count) { 'Unclear' }
    else { 'NotCovered' }
    [pscustomobject]@{ status = $status; policies = $hits }
}

$script:GapsioPrivilegedRolePattern = '(?i)^(Global Administrator|Privileged Role Administrator|Privileged Authentication Administrator|Security Administrator|Application Administrator|Cloud Application Administrator|Conditional Access Administrator|Authentication Administrator|User Administrator|Groups Administrator|Exchange Administrator|SharePoint Administrator|Intune Administrator|Hybrid Identity Administrator|Directory Writers|Helpdesk Administrator|Partner Tier[12] Support|Domain Name Administrator|External Identity Provider Administrator|Security Operator)$'
$script:GapsioAgentRolesStatus = 'Unknown'
function Get-GapsioAgentDirectoryRoles {
    <#
    .SYNOPSIS
    Entra directory roles held by agent identities and agent users (RoleManagement.Read.Directory, feature Core).
    Reads role assignment schedule instances to tell standing assignments from PIM activations; without Entra ID P2
    that endpoint fails and plain role assignments are used (every assignment then counts as standing).
    Returns hashtable principalId (lowercase) -> @( @{ role; roleId; privileged; standing; permanent; scope } ).
    #>
    param([string[]]$PrincipalIds)
    $map = @{}
    $script:GapsioAgentRolesStatus = 'NotAvailable'
    $ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($i in @($PrincipalIds)) { if ($i) { $null = $ids.Add([string]$i) } }
    if (-not $ids.Count) { $script:GapsioAgentRolesStatus = 'NotNeeded'; return $map }
    $defs = @{}
    try {
        foreach ($d in @(Invoke-GapsioGraph -All -Path 'roleManagement/directory/roleDefinitions?$select=id,templateId,displayName,isPrivileged')) {
            if (-not $d) { continue }
            foreach ($k in @([string]$d.id, [string](Get-GapsioProp $d 'templateId'))) { if ($k) { $defs[$k.ToLowerInvariant()] = $d } }
        }
    }
    catch { Add-GapsioWarning "Agent directory roles: role definitions could not be read ($($_.Exception.Message))."; return $map }
    $source = 'schedule'
    $rows = $null
    try { $rows = @(Invoke-GapsioGraph -All -Path 'roleManagement/directory/roleAssignmentScheduleInstances?$select=principalId,roleDefinitionId,directoryScopeId,assignmentType,endDateTime') } catch { $rows = $null }
    if ($null -eq $rows) {
        $source = 'assignments'
        try { $rows = @(Invoke-GapsioGraph -All -Path 'roleManagement/directory/roleAssignments?$select=principalId,roleDefinitionId,directoryScopeId') }
        catch { Add-GapsioWarning "Agent directory roles: role assignments could not be read ($($_.Exception.Message))."; return $map }
    }
    foreach ($r in $rows) {
        if (-not $r) { continue }
        $principal = [string](Get-GapsioProp $r 'principalId')
        if (-not $principal -or -not $ids.Contains($principal)) { continue }
        $rid = ([string](Get-GapsioProp $r 'roleDefinitionId')).ToLowerInvariant()
        $def = $defs[$rid]
        $name = if ($def) { [string]$def.displayName } else { $rid }
        $priv = [bool](Get-GapsioProp $def 'isPrivileged') -or ($name -match $script:GapsioPrivilegedRolePattern)
        $activated = ($source -eq 'schedule' -and [string](Get-GapsioProp $r 'assignmentType') -eq 'Activated')
        $key = $principal.ToLowerInvariant()
        if (-not $map.ContainsKey($key)) { $map[$key] = [System.Collections.Generic.List[object]]::new() }
        $map[$key].Add([pscustomobject]@{
                role = $name; roleId = $rid; privileged = $priv; standing = (-not $activated)
                permanent = $(if ($source -eq 'schedule') { -not $activated -and -not [string](Get-GapsioProp $r 'endDateTime') } else { $null })
                scope = [string](Get-GapsioProp $r 'directoryScopeId')
            })
    }
    $script:GapsioAgentRolesStatus = if ($source -eq 'schedule') { 'Available' } else { 'AvailableWithoutPim' }
    $map
}

function Get-GapsioDeviceCodeCa {
    # Conditional Access policies (enabled or report-only) that block the device code flow (conditions.authenticationFlows).
    param([object[]]$Policies)
    @(foreach ($p in @($Policies)) {
            if (-not $p) { continue }
            $state = [string](Get-GapsioProp $p 'state')
            if (-not $state -or $state -eq 'disabled') { continue }
            $c = Get-GapsioProp $p 'conditions'
            if ([string](Get-GapsioProp (Get-GapsioProp $c 'authenticationFlows') 'transferMethods') -notmatch 'deviceCodeFlow') { continue }
            if ((Get-GapsioCaControls -Policy $p).controls -notcontains 'block') { continue }
            $inc = @(@(Get-GapsioProp (Get-GapsioProp $c 'users') 'includeUsers') | ForEach-Object { [string]$_ })
            [pscustomobject]@{ name = [string]$p.displayName; state = $(if ($state -eq 'enabled') { 'Enabled' } else { 'ReportOnly' }); allUsers = ($inc -contains 'All') }
        })
}

$script:GapsioSoftwareCompliancePattern = '(?i)(restricted|prohibited|unapproved|unsanctioned|blocked|disallowed)_?(apps?|applications?|software)|software_?compliance'
$script:GapsioSoftwareComplianceStatus = 'Unknown'
function Get-GapsioSoftwareCompliance {
    <#
    .SYNOPSIS
    Intune software compliance policies (public preview, Ignite 2026): Windows compliance policies that mark a device
    noncompliant when restricted software – e.g. an unsanctioned local AI agent, identified by MSI product code or
    package family name – is installed. Read from the settings-catalog compliance endpoint (beta,
    DeviceManagementConfiguration.Read.All, feature Core). The setting IDs are not documented yet and are matched by
    pattern; when the endpoint is not available the check is skipped with a notice.
    Returns @( @{ id; name; assigned; entries } ) or $null when it could not be read.
    #>
    $script:GapsioSoftwareComplianceStatus = 'NotAvailable'
    $pols = $null
    try { $pols = @(Invoke-GapsioGraph -Beta -All -Path 'deviceManagement/compliancePolicies?$expand=assignments,settings') }
    catch { Add-GapsioWarning "Intune software compliance (preview): compliance policies could not be read ($($_.Exception.Message)); the check for restricted local agents is skipped."; return $null }
    $out = foreach ($p in $pols) {
        if (-not $p) { continue }
        $defs = @(@(Get-GapsioProp $p 'settings') | ForEach-Object { [string](Get-GapsioProp (Get-GapsioProp $_ 'settingInstance') 'settingDefinitionId') } | Where-Object { $_ })
        $tpl = [string](Get-GapsioProp (Get-GapsioProp $p 'templateReference') 'templateDisplayName')
        $hit = @($defs | Where-Object { $_ -match $script:GapsioSoftwareCompliancePattern })
        if (-not $hit.Count -and $tpl -notmatch '(?i)software') { continue }
        $entries = 0
        foreach ($s in @(Get-GapsioProp $p 'settings')) {
            $json = try { (Get-GapsioProp $s 'settingInstance') | ConvertTo-Json -Depth 20 -Compress } catch { '' }
            $entries += ([regex]::Matches([string]$json, '(?i)\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}|_[a-z0-9]{13}"')).Count
        }
        [pscustomobject]@{ id = [string]$p.id; name = [string](Get-GapsioProp $p 'name'); assigned = (@(Get-GapsioProp $p 'assignments') | Where-Object { $_ }).Count -gt 0; entries = $entries }
    }
    $script:GapsioSoftwareComplianceStatus = 'Available'
    @($out)
}

function Get-GapsioSponsorText {
    param($Object)
    @(@(Get-GapsioProp $Object 'sponsors') | Where-Object { $_ } | ForEach-Object { $n = [string](Get-GapsioProp $_ 'displayName'); $u = [string](Get-GapsioProp $_ 'userPrincipalName'); if ($u) { "$n ($u)" } elseif ($n) { $n } else { [string](Get-GapsioProp $_ 'id') } })
}

function ConvertFrom-GapsioJsonSafe {
    param([string]$Text)
    if (-not $Text -or $Text -in 'null', '[]', '{}') { return @() }
    try { @($Text | ConvertFrom-Json -Depth 10) } catch { @() }
}

function Get-GapsioLocalMcpInfo {
    # Normalises the MCP servers of a local agent: name, command and whether it is loaded unpinned from a public registry.
    param([string]$LocalMcps, [string]$McpServers)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($m in (ConvertFrom-GapsioJsonSafe $LocalMcps)) {
        if (-not $m) { continue }
        $cmd = [string](Get-GapsioProp $m 'commandName')
        $cmdArgs = @(Get-GapsioProp $m 'commandArgs') | ForEach-Object { [string]$_ }
        $line = (@($cmd) + $cmdArgs) -join ' '
        $unpinned = ($cmd -match '^(npx|uvx|pipx|bunx|pnpm|dlx)(\.cmd|\.exe)?$' -and ($line -match '@latest\b' -or $line -match '(^|\s)-y(\s|$)' -or $line -notmatch '@\d'))
        $out.Add([pscustomobject]@{ name = [string](Get-GapsioProp $m 'name'); kind = 'local'; command = $line; unpinned = [bool]$unpinned; endpoint = $null })
    }
    foreach ($m in (ConvertFrom-GapsioJsonSafe $McpServers)) {
        if (-not $m) { continue }
        if ($m -is [string]) { $out.Add([pscustomobject]@{ name = $m; kind = 'remote'; command = $null; unpinned = $false; endpoint = $m }); continue }
        # Structure of AgentsInfo.McpServers is not documented ("server URLs and credential configuration") – look up by common names.
        $name = $null; $kind = $null; $ep = $null
        foreach ($p in $m.PSObject.Properties) {
            if ($p.Name -match '^(name|displayName|serverName)$' -and -not $name) { $name = [string]$p.Value }
            elseif ($p.Name -match '^(type|transport|kind)$' -and -not $kind) { $kind = [string]$p.Value }
            elseif ($p.Name -match '^(endpoint|url|uri|serverUrl|address)$' -and -not $ep) { $ep = [string]$p.Value }
        }
        if (-not $name) { $name = $ep }
        $out.Add([pscustomobject]@{ name = $name; kind = $(if ($kind) { $kind } else { 'remote' }); command = $null; unpinned = $false; endpoint = $ep })
    }
    $out.ToArray()
}

function Add-GapsioAgentsInfoDetails {
    # Copies the documented AgentsInfo properties of a matched row into an inventory entry.
    param($Agent, $Row)
    $Agent.defenderAgentId = [string]$Row.AgentId
    if (-not $Agent.platform) { $Agent.platform = [string](Get-GapsioProp $Row 'Platform') }
    $Agent.publishedStatus = [string](Get-GapsioProp $Row 'PublishedStatus'); $Agent.lifecycle = [string](Get-GapsioProp $Row 'LifecycleStatus')
    if (-not $Agent.version) { $Agent.version = [string](Get-GapsioProp $Row 'Version') }
    if (-not $Agent.created) { $Agent.created = [string](Get-GapsioProp $Row 'CreatedDateTime') }
    $Agent.description = [string](Get-GapsioProp $Row 'Description')
    $Agent.model = [string](Get-GapsioProp $Row 'Model')
    $Agent.availability = [string](Get-GapsioProp $Row 'Availability')
    $Agent.lastPublished = [string](Get-GapsioProp $Row 'LastPublishedDateTime')
    $ic = Get-GapsioProp $Row 'InstanceCount'; if ($null -ne $ic -and "$ic" -ne '') { $Agent.instanceCount = [int]$ic }
    if (-not @($Agent.owners).Count) { $Agent.owners = @(Get-GapsioJsonNames ([string](Get-GapsioProp $Row 'Owners'))) }
    $Agent.sharedWith = Get-GapsioJsonCount ([string](Get-GapsioProp $Row 'SharedWith'))
    $Agent.permissions = Get-GapsioJsonCount ([string](Get-GapsioProp $Row 'Permissions'))
    $Agent.guardrails = Get-GapsioJsonCount ([string](Get-GapsioProp $Row 'Guardrails'))
    $Agent.tools = Get-GapsioJsonCount ([string](Get-GapsioProp $Row 'DeclaredTools'))
    $Agent.dataSources = Get-GapsioJsonCount ([string](Get-GapsioProp $Row 'DeclaredDataSources'))
    $Agent.connectedAgents = @(Get-GapsioJsonNames ([string](Get-GapsioProp $Row 'ConnectedAgents')))
    $Agent.channels = @(Get-GapsioJsonNames ([string](Get-GapsioProp $Row 'Channels')))
    $Agent.endpoints = @(Get-GapsioAgentEndpoints ([string](Get-GapsioProp $Row 'Endpoints')))
    $mcp = [string](Get-GapsioProp $Row 'McpServers'); if (-not $mcp -or $mcp -in 'null', '[]') { $mcp = [string](Get-GapsioProp $Row 'RawMcpServers') }
    if (-not @($Agent.mcpServers).Count) { $Agent.mcpServers = @(Get-GapsioLocalMcpInfo -LocalMcps ([string](Get-GapsioProp $Row 'LocalMcps')) -McpServers $mcp) }
}

function Resolve-GapsioAgentDevices {
    <#
    .SYNOPSIS
    Finds the endpoint device of every local agent and returns deviceId -> device record. Microsoft documents the
    device of a local agent as aadDeviceId and deviceName (RawAgentInfo.localAgentMetadata); a Defender device ID
    (machineId) is used when present. Order: Defender device ID, Entra device ID, device name (also without the DNS
    suffix). The resolved Defender device ID is written back to the row (LocalDeviceId), so the inventory and the
    findings refer to the same device as the endpoint module.
    -Index: columnar device index of the endpoint module (Get-GapsioPagedIndexRaw); -Inline: devices of snapshots
    written by older versions; -GetPage: scriptblock that returns the devices of one page (tests replace it).
    #>
    param([object[]]$AgentsInfo, $Index, [hashtable]$Inline = @{}, [scriptblock]$GetPage = { param($p) Get-GapsioPage -Module 'endpoint' -Name 'devices' -Page $p })
    $out = @{}
    $local = @($AgentsInfo | Where-Object { $_ -and ([string](Get-GapsioProp $_ 'IsLocal')) -match '^(true|1)$' })
    if (-not $local.Count) { return $out }
    $byId = @{}; $byAad = @{}; $byName = @{}   # key -> @(deviceId, page); page -1 = inline record
    $short = { param($n) (([string]$n).ToLowerInvariant() -split '\.')[0] }
    foreach ($d in @($Inline.Values)) {
        $id = [string]$d.deviceId; if (-not $id) { continue }
        $byId[$id] = @($id, -1)
        if ($d.aadDeviceId) { $byAad[([string]$d.aadDeviceId).ToLowerInvariant()] = @($id, -1) }
        if ($d.deviceName) { $byName[(& $short $d.deviceName)] = @($id, -1) }
    }
    if ($Index -and $Index.cols -and $null -ne $Index.cols['deviceId']) {
        $ci = $Index.cols['deviceId']; $ca = $Index.cols['aadDeviceId']; $cn = $Index.cols['deviceName']; $cp = $Index.cols['page']
        foreach ($r in $Index.rows) {
            $ref = @($r[$ci], [int]$r[$cp])
            if (-not $byId.ContainsKey($r[$ci])) { $byId[$r[$ci]] = $ref }
            if ($null -ne $ca -and $r[$ca]) { $k = $r[$ca].ToLowerInvariant(); if (-not $byAad.ContainsKey($k)) { $byAad[$k] = $ref } }
            if ($null -ne $cn -and $r[$cn]) { $k = & $short $r[$cn]; if (-not $byName.ContainsKey($k)) { $byName[$k] = $ref } }
        }
    }
    $pages = @{}
    foreach ($row in $local) {
        $ref = $null
        $id = [string](Get-GapsioProp $row 'LocalDeviceId'); $aad = ([string](Get-GapsioProp $row 'LocalAadDeviceId')).ToLowerInvariant(); $name = [string](Get-GapsioProp $row 'LocalDeviceName')
        if ($id -and $byId.ContainsKey($id)) { $ref = $byId[$id] }
        elseif ($aad -and $byAad.ContainsKey($aad)) { $ref = $byAad[$aad] }
        elseif ($name -and $byName.ContainsKey((& $short $name))) { $ref = $byName[(& $short $name)] }
        if (-not $ref) { continue }
        $devId = [string]$ref[0]
        if (-not $out.ContainsKey($devId)) {
            if ($ref[1] -lt 0) { $out[$devId] = $Inline[$devId] }
            else {
                $pg = [int]$ref[1]; if (-not $pages.ContainsKey($pg)) { $pages[$pg] = @(& $GetPage $pg) }
                foreach ($d in $pages[$pg]) { if ([string]$d.deviceId -eq $devId) { $out[$devId] = $d } }
            }
        }
        if ($out.ContainsKey($devId)) { $row | Add-Member -NotePropertyName LocalDeviceId -NotePropertyValue $devId -Force }
    }
    $out
}

function Set-GapsioLocalAgentContext {
    # Attaches local endpoint context (device, user, autoApprove, trustedProcess, Defender runtime protection, MXC) to a local agent.
    param($Agent, $Row, [hashtable]$EndpointDevices = @{})
    $devId = [string](Get-GapsioProp $Row 'LocalDeviceId')
    $ep = if ($devId -and $EndpointDevices.ContainsKey($devId)) { $EndpointDevices[$devId] } else { $null }
    $Agent.vendor = [string](Get-GapsioProp $Row 'Vendor')
    $Agent.user = [string](Get-GapsioProp $Row 'LocalUser')
    if (-not $Agent.user) {
        $acct = [string](Get-GapsioProp $Row 'LocalAccountName'); $dom = [string](Get-GapsioProp $Row 'LocalAccountDomain')
        $Agent.user = if ($acct -and $dom) { "$dom\$acct" } else { $acct }
    }
    $Agent.autoApprove = ([string](Get-GapsioProp $Row 'AutoApprove')) -match '^(true|1)$'
    $tp = [string](Get-GapsioProp $Row 'TrustedProcess')
    $Agent.trustedProcess = if ($tp) { $tp -match '^(true|1)$' } else { $null }
    $Agent.process = [string](Get-GapsioProp $Row 'Process')
    $Agent.device = [ordered]@{
        id = $devId; name = [string](Get-GapsioProp $Row 'LocalDeviceName')
        os = $(if ([string](Get-GapsioProp $Row 'LocalOs')) { [string](Get-GapsioProp $Row 'LocalOs') } elseif ($ep) { [string]$ep.os } else { $null })
        group = $(if ($ep) { [string]$ep.deviceGroup } else { $null })
        tamper = $(if ($ep) { [string](Get-GapsioProp $ep.checks 'TamperProtection') } else { $null })
        localExclusions = $(if ($ep) { [int]$ep.localExclusions } else { $null })
        asrBelowMinimum = $(if ($ep) { $ep.asrBelowMinimum } else { $null })
        avMode = $(if ($ep) { [string]$ep.avModeText } else { $null })
        # Defender runtime protection, network inspection & MXC containment as configured by policy (endpoint module); $null = not evaluated
        runtimeProtection = $(if ($ep) { [string](Get-GapsioProp $ep 'aiAgentProtection') } else { $null })
        networkInspection = $(if ($ep) { [string](Get-GapsioProp $ep 'aiAgentNetworkInspection') } else { $null })
        mxcContainment    = $(if ($ep) { [string](Get-GapsioProp $ep 'mxcContainment') } else { $null })
    }
    if (-not $Agent.device.runtimeProtection) { $Agent.device.runtimeProtection = $null }
    if (-not $Agent.device.networkInspection) { $Agent.device.networkInspection = $null }
    if (-not $Agent.device.mxcContainment) { $Agent.device.mxcContainment = $null }
    if (-not $Agent.device.name -and $ep) { $Agent.device.name = [string]$ep.deviceName }
}

function Get-GapsioAgentInventory {
    <#
    .SYNOPSIS
    Merges Entra Agent ID, the Agent 365 registry and Defender AgentsInfo into one agent inventory and rates the
    Conditional Access coverage per agent identity and agent user. Local agents (with or without Entra Agent ID) get
    device context; cloud and Entra-backed local agents also get risk, permission blast radius and sign-in activity.
    #>
    param($Directory, [object[]]$Registry, [object[]]$AgentsInfo, $Ca, [hashtable]$EndpointDevices = @{},
        [hashtable]$RiskyAgents = @{}, [hashtable]$AgentPermissions = @{}, [hashtable]$AgentActivity = @{}, [hashtable]$DirectoryRoles = @{})
    $bpByApp = @{}; $bpById = @{}
    foreach ($b in $Directory.Blueprints) { $bpByApp[([string]$b.appId).ToLowerInvariant()] = $b; $bpById[([string]$b.id).ToLowerInvariant()] = $b }
    $bppByApp = @{}; foreach ($b in $Directory.BlueprintPrincipals) { $bppByApp[([string]$b.appId).ToLowerInvariant()] = $b }
    $userByParent = @{}; foreach ($u in $Directory.Users) { $k = ([string](Get-GapsioProp $u 'identityParentId')).ToLowerInvariant(); if ($k) { $userByParent[$k] = $u } }
    $regByIdentity = @{}; foreach ($r in @($Registry)) { $k = ([string](Get-GapsioProp $r 'agentIdentityId')).ToLowerInvariant(); if ($k) { $regByIdentity[$k] = $r } }
    $regSource = { param($r) $s = [string](Get-GapsioProp $r 'gapsioSource'); if ($s) { $s } else { 'Agent365Registry' } }
    $aiByEntra = @{}
    foreach ($a in @($AgentsInfo)) { $k = ([string](Get-GapsioProp $a 'EntraAgentId')).ToLowerInvariant(); if ($k) { $aiByEntra[$k] = $a } }

    $usedReg = @{}; $usedAi = @{}; $usedUsers = @{}; $attrByIdentity = @{}
    $agents = [System.Collections.Generic.List[object]]::new()

    $newAgent = {
        param([string]$Name, [string]$Type)
        [ordered]@{
            name = $Name; agentType = $Type; sources = [System.Collections.Generic.List[string]]::new(); platform = $null; platformCategory = $null
            blueprintAppId = $null; blueprintId = $null; blueprintName = $null; blueprintPrincipalId = $null; blueprintPublisher = $null
            agentId = $null; agentAppId = $null; agentEnabled = $null; disabledByMicrosoft = $null
            agentUserId = $null; agentUserUpn = $null; agentUserEnabled = $null
            sponsors = @(); owners = @(); created = $null; publishedStatus = $null; lifecycle = $null; registryId = $null; defenderAgentId = $null
            publisher = $null; blocked = $null; availableTo = $null; deployedTo = $null
            vendor = $null; version = $null; device = $null; user = $null; autoApprove = $null; trustedProcess = $null; process = $null; mcpServers = @()
            description = $null; model = $null; availability = $null; lastPublished = $null; instanceCount = $null
            sharedWith = $null; permissions = $null; guardrails = $null; tools = $null; dataSources = $null; connectedAgents = @(); channels = @(); endpoints = @()
            riskLevel = $null; riskState = $null; riskDetail = $null
            grantedPermissions = @(); highRiskPermissions = @(); directoryRoles = @()
            lastActive = $null; inactiveDays = $null
            caIdentity = $null; caUser = $null
        }
    }

    foreach ($i in $Directory.Identities) {
        $a = & $newAgent ([string]$i.displayName) 'Cloud'
        $a.sources.Add('EntraAgentId')
        $a.agentId = [string]$i.id; $a.agentAppId = [string]$i.appId; $a.agentEnabled = [bool](Get-GapsioProp $i 'accountEnabled')
        $a.disabledByMicrosoft = [string](Get-GapsioProp $i 'disabledByMicrosoftStatus')
        $a.created = [string](Get-GapsioProp $i 'createdDateTime')
        $a.sponsors = @(Get-GapsioSponsorText $i)
        $csa = Get-GapsioProp $i 'customSecurityAttributes'
        if ($null -ne $csa) { $attrByIdentity[([string]$i.id).ToLowerInvariant()] = $csa }
        $bpApp = ([string](Get-GapsioProp $i 'agentIdentityBlueprintId')).ToLowerInvariant()
        $a.blueprintAppId = [string](Get-GapsioProp $i 'agentIdentityBlueprintId')
        if ($bpApp -and $bpByApp.ContainsKey($bpApp)) { $b = $bpByApp[$bpApp]; $a.blueprintId = [string]$b.id; $a.blueprintName = [string]$b.displayName; $a.blueprintPublisher = [string](Get-GapsioProp $b 'publisherDomain') }
        if ($bpApp -and $bppByApp.ContainsKey($bpApp)) { $bp = $bppByApp[$bpApp]; $a.blueprintPrincipalId = [string]$bp.id; if (-not $a.blueprintName) { $a.blueprintName = [string]$bp.displayName } }
        $u = $userByParent[([string]$i.id).ToLowerInvariant()]
        if ($u) { $usedUsers[[string]$u.id] = $true; $a.agentUserId = [string]$u.id; $a.agentUserUpn = [string]$u.userPrincipalName; $a.agentUserEnabled = [bool](Get-GapsioProp $u 'accountEnabled') }
        $r = $regByIdentity[([string]$i.id).ToLowerInvariant()]
        if ($r) { $usedReg[[string]$r.id] = $true; $a.sources.Add((& $regSource $r)); $a.registryId = [string]$r.id; $a.platform = [string](Get-GapsioProp $r 'originatingStore'); $a.owners = @(Get-GapsioProp $r 'ownerIds'); Add-GapsioPackageDetails $a $r }
        $ai = $aiByEntra[([string]$i.id).ToLowerInvariant()]
        if (-not $ai) { $ai = $aiByEntra[([string]$i.appId).ToLowerInvariant()] }
        if ($ai) {
            $usedAi[[string]$ai.AgentId] = $true; $a.sources.Add('DefenderAgentsInfo')
            if ([string](Get-GapsioProp $ai 'IsLocal') -match '^(true|1)$') {
                # Local agent that also has a Microsoft Entra Agent ID (Ignite 2026: GitHub Copilot CLI, Claude Code, ...)
                $a.agentType = 'Local'
                Set-GapsioLocalAgentContext -Agent $a -Row $ai -EndpointDevices $EndpointDevices
            }
            Add-GapsioAgentsInfoDetails $a $ai
        }
        if (-not $a.platform) { $a.platform = 'Entra Agent ID' }
        $agents.Add($a)
    }

    # Registry entries without an Entra agent identity
    foreach ($r in @($Registry)) {
        if (-not $r -or $usedReg.ContainsKey([string]$r.id)) { continue }
        $a = & $newAgent ([string]$r.displayName) 'Cloud'
        $a.sources.Add((& $regSource $r)); $a.registryId = [string]$r.id; $a.platform = [string](Get-GapsioProp $r 'originatingStore')
        $a.owners = @(Get-GapsioProp $r 'ownerIds'); $a.created = [string](Get-GapsioProp $r 'createdDateTime')
        Add-GapsioPackageDetails $a $r
        $bpObj = ([string](Get-GapsioProp $r 'agentIdentityBlueprintId')).ToLowerInvariant()
        if ($bpObj -and $bpById.ContainsKey($bpObj)) { $b = $bpById[$bpObj]; $a.blueprintId = [string]$b.id; $a.blueprintAppId = [string]$b.appId; $a.blueprintName = [string]$b.displayName }
        $uid = [string](Get-GapsioProp $r 'agentUserId')
        if ($uid) { $a.agentUserId = $uid; $u = @($Directory.Users | Where-Object { $_.id -eq $uid })[0]; if ($u) { $usedUsers[$uid] = $true; $a.agentUserUpn = [string]$u.userPrincipalName; $a.agentUserEnabled = [bool](Get-GapsioProp $u 'accountEnabled') } }
        $rApp = [string](Get-GapsioProp $r 'appId')
        $ai = @($AgentsInfo | Where-Object { $_ -and ([string]$_.AgentId -eq [string]$r.id -or ([string]$_.SourceAgentId -and [string]$_.SourceAgentId -eq [string](Get-GapsioProp $r 'sourceAgentId')) -or ($rApp -and [string](Get-GapsioProp $_ 'EntraAgentId') -eq $rApp)) })[0]
        if ($ai) { $usedAi[[string]$ai.AgentId] = $true; $a.sources.Add('DefenderAgentsInfo'); Add-GapsioAgentsInfoDetails $a $ai }
        $agents.Add($a)
    }

    # Defender inventory without an Entra agent identity: cloud agents and local agents on endpoints
    foreach ($ai in @($AgentsInfo)) {
        if (-not $ai -or $usedAi.ContainsKey([string]$ai.AgentId)) { continue }
        $isLocal = [string](Get-GapsioProp $ai 'IsLocal') -match '^(true|1)$'
        $a = & $newAgent ([string]$ai.Name) $(if ($isLocal) { 'Local' } else { 'Cloud' })
        $a.sources.Add('DefenderAgentsInfo')
        if ([string](Get-GapsioProp $ai 'EntraBlueprintId')) { $a.blueprintAppId = [string](Get-GapsioProp $ai 'EntraBlueprintId') }
        if ($isLocal) { Set-GapsioLocalAgentContext -Agent $a -Row $ai -EndpointDevices $EndpointDevices }
        Add-GapsioAgentsInfoDetails $a $ai
        $agents.Add($a)
    }

    # Agent users without an agent identity (orphaned)
    foreach ($u in $Directory.Users) {
        if ($usedUsers.ContainsKey([string]$u.id)) { continue }
        $a = & $newAgent ([string]$u.displayName) 'Cloud'
        $a.sources.Add('EntraAgentId'); $a.platform = 'Entra Agent ID'
        $a.agentUserId = [string]$u.id; $a.agentUserUpn = [string]$u.userPrincipalName; $a.agentUserEnabled = [bool](Get-GapsioProp $u 'accountEnabled')
        $a.sponsors = @(Get-GapsioSponsorText $u); $a.created = [string](Get-GapsioProp $u 'createdDateTime')
        $agents.Add($a)
    }

    $now = [DateTime]::UtcNow
    # Conditional Access, risk, permissions, activity and drift keys
    foreach ($a in $agents) {
        $a.platformCategory = Get-GapsioAgentPlatformCategory -Platform $a.platform -AgentType $a.agentType
        $idKey = if ($a.agentId) { $a.agentId.ToLowerInvariant() } else { $null }
        $uidKey = if ($a.agentUserId) { $a.agentUserId.ToLowerInvariant() } else { $null }

        if ($idKey -and $RiskyAgents -and $RiskyAgents.ContainsKey($idKey)) {
            $rk = $RiskyAgents[$idKey]
            $a.riskLevel = $rk.riskLevel; $a.riskState = $rk.riskState; $a.riskDetail = $rk.riskDetail
        }
        if ($idKey -and $AgentPermissions -and $AgentPermissions.ContainsKey($idKey)) {
            $pm = $AgentPermissions[$idKey]
            $a.grantedPermissions = @($pm.permissions); $a.highRiskPermissions = @($pm.highRisk)
        }
        if ($DirectoryRoles) {
            $a.directoryRoles = @(foreach ($k in @($idKey, $uidKey)) { if ($k -and $DirectoryRoles.ContainsKey($k)) { $DirectoryRoles[$k] } })
        }
        if ($AgentActivity) {
            $tsList = @()
            if ($idKey -and $AgentActivity.ContainsKey($idKey)) { $tsList += $AgentActivity[$idKey] }
            if ($uidKey -and $AgentActivity.ContainsKey($uidKey)) { $tsList += $AgentActivity[$uidKey] }
            if ($tsList.Count) {
                $a.lastActive = @($tsList | Sort-Object -Descending)[0]
                try { $a.inactiveDays = [int][Math]::Floor(($now - (ConvertTo-GapsioUtc $a.lastActive)).TotalDays) } catch { }
            }
            elseif ($a.created) {
                try { $a.inactiveDays = [int][Math]::Floor(($now - (ConvertTo-GapsioUtc $a.created)).TotalDays) } catch { }
            }
        }

        if ($a.agentId) {
            $ids = @($a.agentId, $a.blueprintId, $a.blueprintAppId, $a.blueprintPrincipalId)
            $csa = if ($attrByIdentity.ContainsKey($idKey)) { $attrByIdentity[$idKey] } else { $null }
            $a.caIdentity = Get-GapsioAgentCaCoverage -Policies $Ca.Policies -Kind Identity -Ids $ids -DirectId $a.agentId -SecurityDefaults $Ca.SecurityDefaults -CustomAttributes $csa
        }
        elseif ($a.agentType -eq 'Local') { $a.caIdentity = [pscustomobject]@{ status = 'UserContext'; policies = @() } }
        elseif ($a.agentUserId) { $a.caIdentity = [pscustomobject]@{ status = 'IdentityMissing'; policies = @() } }
        else { $a.caIdentity = [pscustomobject]@{ status = 'NoAgentId'; policies = @() } }
        if ($a.agentUserId) { $a.caUser = Get-GapsioAgentCaCoverage -Policies $Ca.Policies -Kind User -Ids @($a.agentUserId) -DirectId $a.agentUserId -SecurityDefaults $Ca.SecurityDefaults }

        $a.key = Get-GapsioHash "agent|$(if ($a.agentId) { $a.agentId } elseif ($a.registryId) { "reg:$($a.registryId)" } elseif ($a.defenderAgentId) { "mde:$($a.defenderAgentId)" } else { "user:$($a.agentUserId)" })"
        $where = if ($a.device) { " @ $($a.device.name)" } else { '' }
        $a.label = New-GapsioText "$($a.agentType) agent $($a.name)$where" "$(if ($a.agentType -eq 'Local') { 'Lokaler' } else { 'Cloud-' })Agent $($a.name)$where"
        $a.state = if ($a.agentType -eq 'Local') { "autoApprove=$($a.autoApprove); mcp=$(@($a.mcpServers).Count)$(if ($a.agentId) { "; ca=$($a.caIdentity.status)" })" } else { "agent=$($a.caIdentity.status)$(if ($a.caUser) { "; agentUser=$($a.caUser.status)" })" }
        $a.fp = Get-GapsioHash "$($a.state)|$($a.agentEnabled)|$($a.agentUserEnabled)|$(@($a.sponsors) -join ',')|$($a.blueprintAppId)|$($a.version)|$($a.guardrails)|$(@($a.endpoints | Where-Object { $_.external }).Count)|$(@($a.mcpServers).Count)|$($a.riskLevel)|$($a.riskState)|$(@($a.highRiskPermissions) -join ',')|$(@($a.directoryRoles | Where-Object { $_.standing } | ForEach-Object { $_.role } | Sort-Object -Unique) -join ',')"
        $a.sources = @($a.sources | Select-Object -Unique)
    }
    @($agents | ForEach-Object { [pscustomobject]$_ })
}

function Get-GapsioAgentPolicySummary {
    # CA policies that target agents – with target, effect and the number of agents they actually cover.
    param([object[]]$Policies, [object[]]$Agents)
    $out = foreach ($p in @($Policies)) {
        $c = Get-GapsioProp $p 'conditions'
        $ca = Get-GapsioProp $c 'clientApplications'; $u = Get-GapsioProp $c 'users'
        $inc = @(Get-GapsioProp $ca 'includeAgentIdServicePrincipals') | Where-Object { $_ }
        $exc = @(Get-GapsioProp $ca 'excludeAgentIdServicePrincipals') | Where-Object { $_ }
        $flt = [string](Get-GapsioProp (Get-GapsioProp $ca 'agentIdServicePrincipalFilter') 'rule')
        $incU = @(Get-GapsioProp $u 'includeUsers') | Where-Object { $_ }
        $someUsers = @($incU | Where-Object { $id = $_; @($Agents | Where-Object { $_.agentUserId -eq $id }).Count }).Count
        if (-not $inc -and -not $flt -and -not ($incU -contains 'AllAgentIdUsers') -and -not $someUsers) { continue }
        # Targets as codes: AllAgentIdentities | SomeAgentIdentities(count) | AttributeFilter(rule) | AllAgentUsers | SomeAgentUsers(count)
        $targets = @()
        if ($inc -contains 'All') { $targets += [pscustomobject]@{ code = 'AllAgentIdentities' } } elseif ($inc) { $targets += [pscustomobject]@{ code = 'SomeAgentIdentities'; count = @($inc).Count } }
        if ($flt) { $targets += [pscustomobject]@{ code = 'AttributeFilter'; rule = $flt } }
        if ($incU -contains 'AllAgentIdUsers') { $targets += [pscustomobject]@{ code = 'AllAgentUsers' } } elseif ($someUsers) { $targets += [pscustomobject]@{ code = 'SomeAgentUsers'; count = $someUsers } }
        $apps = Get-GapsioProp $c 'applications'
        $incApps = @(Get-GapsioProp $apps 'includeApplications') | Where-Object { $_ }
        $resources = if ($incApps -contains 'All') { 'All' } elseif ($incApps -contains 'AllAgentIdResources') { 'AllAgentResources' } elseif ($incApps) { "$(@($incApps).Count)" } else { $null }
        $state = switch ([string]$p.state) { 'enabled' { 'Enabled' } 'enabledForReportingButNotEnforced' { 'ReportOnly' } default { 'Disabled' } }
        $ctl = Get-GapsioCaControls -Policy $p
        $covId = @($Agents | Where-Object { $_.caIdentity -and @($_.caIdentity.policies | Where-Object { $_.id -eq $p.id -and $_.applies }).Count }).Count
        $covUser = @($Agents | Where-Object { $_.caUser -and @($_.caUser.policies | Where-Object { $_.id -eq $p.id -and $_.applies }).Count }).Count
        [pscustomobject]@{
            key = Get-GapsioHash "capol|$($p.id)"
            fp = Get-GapsioHash "$state|$(@($inc) -join ',')|$(@($exc) -join ',')|$flt|$(@($incU) -join ',')|$($ctl.controls -join ',')|$($ctl.riskLevels -join ',')"
            label = New-GapsioText "CA policy $($p.displayName)" "CA-Richtlinie $($p.displayName)"
            state = $state
            id = [string]$p.id; name = [string]$p.displayName
            targets = $targets; excludes = @($exc).Count; resources = $resources
            controls = $ctl.controls; operator = $ctl.operator; riskLevels = $ctl.riskLevels
            coveredIdentities = $covId; coveredUsers = $covUser
            modified = [string](Get-GapsioProp $p 'modifiedDateTime')
        }
    }
    @($out)
}

function Get-GapsioAgentFindings {
    param([object[]]$Agents, [object[]]$PolicySummary, [bool]$SecurityDefaults, [object[]]$McpInventory = @(), [bool]$ActivityChecked = $false, [int]$InactiveDays = 60,
        $CaPolicies = $null, $SoftwareCompliance = $null, [hashtable]$HardDeletion = $null)
    $f = [System.Collections.Generic.List[object]]::new()
    $T = { param($en, $de) New-GapsioText -En $en -De $de }
    # A tenant without agents passes $null: piping it on would yield one empty "agent" and a finding without a name
    $Agents = @($Agents | Where-Object { $_ })
    $cloud = @($Agents | Where-Object { $_.agentType -ne 'Local' })
    $withId = @($Agents | Where-Object { $_.agentId })
    $withUser = @($Agents | Where-Object { $_.agentUserId })
    $names = { param($pols, $filter) (@($pols | Where-Object $filter | ForEach-Object { $_.name }) -join ', ') }

    if ($SecurityDefaults -and ($withId.Count -or $withUser.Count)) {
        $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'ConditionalAccess' -Title (& $T 'Security defaults enabled – Conditional Access is not evaluated' 'Sicherheitsstandards aktiv – Conditional Access greift nicht') `
                    -Detail (& $T 'While security defaults are enabled, no Conditional Access policies are evaluated – not for agents either.' 'Solange die Sicherheitsstandards (Security Defaults) aktiv sind, werden keine Conditional-Access-Richtlinien ausgewertet – auch nicht für Agents.') `
                    -Recommendation (& $T 'Move to Conditional Access and create policies for agent identities and agent users.' 'Auf Conditional Access umstellen und Richtlinien für Agent-Identitäten und Agent-User anlegen.') -Subject 'secdefaults'))
    }
    $activeId = @($PolicySummary | Where-Object { $_.state -eq 'Enabled' -and @($_.targets | Where-Object { $_.code -in 'AllAgentIdentities', 'SomeAgentIdentities', 'AttributeFilter' }).Count })
    $activeUser = @($PolicySummary | Where-Object { $_.state -eq 'Enabled' -and @($_.targets | Where-Object { $_.code -in 'AllAgentUsers', 'SomeAgentUsers' }).Count })
    if ($withId.Count -and -not $activeId.Count -and -not $SecurityDefaults) {
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'ConditionalAccess' -Title (& $T 'No enabled Conditional Access policy for agent identities' 'Keine aktive Conditional-Access-Richtlinie für Agent-Identitäten') `
                    -Detail (& $T "The tenant has $($withId.Count) agent identit(ies) but no enabled policy targets agent identities. Policies for users or workload identities do not apply to agents." "Im Mandanten gibt es $($withId.Count) Agent-Identität(en), aber keine aktive Richtlinie, die Agent-Identitäten adressiert. Richtlinien für Benutzer oder Workload-Identitäten gelten nicht für Agents.") `
                    -Recommendation (& $T 'At minimum: block "All agent identities" except approved blueprints/agents (via custom security attributes) and block high-risk agents.' 'Mindestens: „Alle Agent-Identitäten“ blockieren außer freigegebenen Blueprints/Agents (per Custom Security Attribute) und Agents mit hohem Risiko blockieren.') -Subject 'no-ca-identity'))
    }
    if ($withUser.Count -and -not $activeUser.Count -and -not $SecurityDefaults) {
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'ConditionalAccess' -Title (& $T 'No enabled Conditional Access policy for agent users' 'Keine aktive Conditional-Access-Richtlinie für Agent-User') `
                    -Detail (& $T "The tenant has $($withUser.Count) agent user(s). Policies for ""All users"" and group assignments do not apply to agent users – they must be targeted via ""All agent users"" or individually." "Im Mandanten gibt es $($withUser.Count) Agent-User. Richtlinien für `„Alle Benutzer`“ und Gruppen-Zuweisungen gelten für Agent-User nicht – sie müssen über `„Alle Agent-User`“ bzw. einzeln adressiert werden.") `
                    -Recommendation (& $T 'Create a policy for "All agent users" (e.g. block risky agent users, require a compliant device/network).' 'Richtlinie für „Alle Agent-User“ anlegen (z. B. riskante Agent-User blockieren, konformes Gerät/Netzwerk verlangen).') -Subject 'no-ca-user'))
    }

    foreach ($a in $cloud) {
        $id = if ($a.agentId) { $a.agentId } elseif ($a.registryId) { $a.registryId } else { $a.defenderAgentId }
        if ($a.agentId -and $a.agentEnabled) {
            switch ($a.caIdentity.status) {
                'NotCovered' { if ($activeId.Count) { $f.Add((New-GapsioFinding -Severity 'High' -Category 'ConditionalAccess' -Title (& $T "Agent without Conditional Access: $($a.name)" "Agent ohne Conditional Access: $($a.name)") -Detail (& $T "Agent identity $($a.agentId) (blueprint $($a.blueprintAppId)) is not covered by any Conditional Access policy." "Die Agent-Identität $($a.agentId) (Blueprint $($a.blueprintAppId)) wird von keiner Conditional-Access-Richtlinie erfasst.") -Recommendation (& $T 'Add the agent or its blueprint to an agent policy, or classify it with a custom security attribute.' 'Agent bzw. Blueprint in eine Agent-Richtlinie aufnehmen oder per Custom Security Attribute klassifizieren.') -Subject "ca-id|$id")) } }
                'ReportOnly' { $n = & $names $a.caIdentity.policies { $_.applies }; $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'ConditionalAccess' -Title (& $T "Agent covered by report-only policies only: $($a.name)" "Agent nur durch Report-only-Richtlinien erfasst: $($a.name)") -Detail (& $T "Policies: $n. Report-only only logs." "Richtlinien: $n. Report-only protokolliert nur.") -Recommendation (& $T 'Review the sign-in logs of the agent identity and enable the policy.' 'Sign-in-Logs der Agent-Identität prüfen und Richtlinie aktivieren.') -Subject "ca-ro|$id")) }
                'Excluded' { $n = & $names $a.caIdentity.policies { $_.excluded }; $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'ConditionalAccess' -Title (& $T "Agent excluded from Conditional Access: $($a.name)" "Agent von Conditional Access ausgenommen: $($a.name)") -Detail (& $T "Excluded in: $n." "Ausgenommen in: $n.") -Recommendation (& $T 'Justify and document the exclusion or remove it.' 'Ausnahme begründen und dokumentieren oder entfernen.') -Subject "ca-ex|$id")) }
                'Unclear' { $n = & $names $a.caIdentity.policies { $true }; $f.Add((New-GapsioFinding -Severity 'Low' -Category 'ConditionalAccess' -Title (& $T "Coverage by attribute filter cannot be verified: $($a.name)" "Abdeckung per Attributfilter nicht prüfbar: $($a.name)") -Detail (& $T "The policies $n select agents by custom security attributes. Whether this agent is covered depends on its attributes." "Die Richtlinien $n wählen Agents über Custom Security Attributes aus. Ob dieser Agent erfasst wird, hängt von seinen Attributen ab.") -Recommendation (& $T "Check the agent's custom security attributes." 'Custom Security Attributes des Agents prüfen.') -Subject "ca-flt|$id")) }
            }
        }
        if ($a.agentUserId -and $a.agentUserEnabled -and $a.caUser) {
            switch ($a.caUser.status) {
                'NotCovered' { if ($activeUser.Count) { $f.Add((New-GapsioFinding -Severity 'High' -Category 'ConditionalAccess' -Title (& $T "Agent user without Conditional Access: $($a.agentUserUpn)" "Agent-User ohne Conditional Access: $($a.agentUserUpn)") -Detail (& $T "The agent user of '$($a.name)' is not covered by any policy. ""All users"" does not include agent users." "Der Agent-User von '$($a.name)' wird von keiner Richtlinie erfasst. `„Alle Benutzer`“ schließt Agent-User nicht ein.") -Recommendation (& $T 'Include agent users via "All agent users" or individually.' 'Agent-User über „Alle Agent-User“ oder einzeln in eine Richtlinie aufnehmen.') -Subject "ca-user|$($a.agentUserId)")) } }
                'ReportOnly' { $n = & $names $a.caUser.policies { $_.applies }; $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'ConditionalAccess' -Title (& $T "Agent user covered by report-only policies only: $($a.agentUserUpn)" "Agent-User nur durch Report-only-Richtlinien erfasst: $($a.agentUserUpn)") -Detail (& $T "Policies: $n." "Richtlinien: $n.") -Recommendation (& $T 'Enable the policy after evaluation.' 'Richtlinie nach Auswertung aktivieren.') -Subject "ca-user-ro|$($a.agentUserId)")) }
                'Excluded' { $n = & $names $a.caUser.policies { $_.excluded }; $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'ConditionalAccess' -Title (& $T "Agent user excluded from Conditional Access: $($a.agentUserUpn)" "Agent-User von Conditional Access ausgenommen: $($a.agentUserUpn)") -Detail (& $T "Excluded in: $n." "Ausgenommen in: $n.") -Recommendation (& $T 'Justify the exclusion or remove it.' 'Ausnahme begründen oder entfernen.') -Subject "ca-user-ex|$($a.agentUserId)")) }
            }
        }
        if ($a.agentId -and -not @($a.sponsors).Count) {
            $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'Accountability' -Title (& $T "Agent without sponsor: $($a.name)" "Agent ohne Sponsor: $($a.name)") -Detail (& $T 'No sponsor (accountable person or group) is set for the agent identity. Without a sponsor there is no recertification and no contact.' 'Für die Agent-Identität ist kein Sponsor (verantwortliche Person oder Gruppe) hinterlegt. Ohne Sponsor fehlen Rezertifizierung und Ansprechpartner.') -Recommendation (& $T 'Set a sponsor in Entra (Agent ID).' 'Sponsor in Entra (Agent ID) setzen.') -Subject "sponsor|$id"))
        }
        if ($a.disabledByMicrosoft -and $a.disabledByMicrosoft -ne 'NotDisabled') {
            $f.Add((New-GapsioFinding -Severity 'High' -Category 'Agent' -Title (& $T "Agent disabled by Microsoft: $($a.name)" "Agent von Microsoft deaktiviert: $($a.name)") -Detail (& $T "Status: $($a.disabledByMicrosoft)." "Status: $($a.disabledByMicrosoft).") -Recommendation (& $T 'Investigate the agent and inform the owners.' 'Agent untersuchen und Verantwortliche informieren.') -Subject "msdisabled|$id"))
        }
        if ($a.agentId -and $a.blueprintAppId -and -not $a.blueprintName) {
            $f.Add((New-GapsioFinding -Severity 'Low' -Category 'Agent' -Title (& $T "Blueprint unknown in this tenant: $($a.name)" "Blueprint im Mandanten unbekannt: $($a.name)") -Detail (& $T "The agent identity references blueprint $($a.blueprintAppId), which is visible neither as a blueprint nor as a blueprint principal." "Die Agent-Identität verweist auf Blueprint $($a.blueprintAppId), der weder als Blueprint noch als Blueprint-Principal sichtbar ist.") -Recommendation (& $T 'Check where the agent comes from (third-party blueprint?).' 'Herkunft des Agents prüfen (Drittanbieter-Blueprint?).') -Subject "bp|$id"))
        }
        if (-not $a.agentId -and $a.agentUserId) {
            $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'Agent' -Title (& $T "Orphaned agent user: $($a.agentUserUpn)" "Verwaister Agent-User: $($a.agentUserUpn)") -Detail (& $T 'There is no (longer an) agent identity for this agent user. Orphaned accounts keep their permissions and licences.' 'Zu diesem Agent-User gibt es keine Agent-Identität (mehr). Verwaiste Konten behalten ihre Rechte und Lizenzen.') -Recommendation (& $T 'Disable or delete the agent user if the agent no longer exists.' 'Agent-User deaktivieren bzw. löschen, wenn der Agent nicht mehr existiert.') -Subject "orphan|$($a.agentUserId)"))
        }
        if (-not $a.agentId -and -not $a.agentUserId) {
            $f.Add((New-GapsioFinding -Severity 'Low' -Category 'Agent' -Title (& $T "Cloud agent without Entra Agent ID: $($a.name)" "Cloud-Agent ohne Entra Agent ID: $($a.name)") -Detail (& $T "Platform: $($a.platform). Without an agent identity neither Conditional Access nor Identity Protection applies to this agent; it uses the user's identity or its own credentials." "Plattform: $($a.platform). Ohne Agent-Identität greifen weder Conditional Access noch Identity Protection für diesen Agent; er nutzt die Identität des Benutzers oder eigene Anmeldedaten.") -Recommendation (& $T 'Check whether the agent can be moved to Entra Agent ID.' 'Prüfen, ob der Agent auf Entra Agent ID umgestellt werden kann.') -Subject "noid|$id"))
        }
        # Defender AgentsInfo: Guardrails is documented as "guardrails attached to the agent and their coverage" – an explicitly empty
        # value (not null) means none are attached. Only published, active agents are rated.
        if ($a.defenderAgentId -and $a.guardrails -eq 0 -and $a.lifecycle -ne 'Blocked' -and $a.lifecycle -ne 'Uninstalled' -and $a.lifecycle -ne 'Deleted' -and $a.publishedStatus -ne 'Draft') {
            $f.Add((New-GapsioFinding -Severity 'Low' -Category 'Agent' -Title (& $T "Agent without guardrails: $($a.name)" "Agent ohne Guardrails: $($a.name)") -Detail (& $T "Defender reports no guardrails for this agent ($($a.platform)). Tools: $(if ($null -ne $a.tools) { $a.tools } else { '?' }), data sources: $(if ($null -ne $a.dataSources) { $a.dataSources } else { '?' }), MCP servers: $(@($a.mcpServers).Count)." "Defender meldet für diesen Agent ($($a.platform)) keine Guardrails. Tools: $(if ($null -ne $a.tools) { $a.tools } else { '?' }), Datenquellen: $(if ($null -ne $a.dataSources) { $a.dataSources } else { '?' }), MCP-Server: $(@($a.mcpServers).Count).") -Recommendation (& $T 'Attach guardrails (content/prompt filters, tool restrictions) on the agent platform, at least for agents with tools or external data sources.' 'Guardrails (Inhalts-/Prompt-Filter, Tool-Einschränkungen) auf der Agent-Plattform hinterlegen, mindestens für Agents mit Tools oder externen Datenquellen.') -Subject "guard|$id"))
        }
        $ext = @($a.endpoints | Where-Object { $_.external -eq $true })
        if ($ext.Count) {
            $urls = (@($ext | ForEach-Object { $_.url } | Where-Object { $_ }) -join ', ')
            $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'Agent' -Title (& $T "Agent endpoint reachable from outside: $($a.name)" "Agent-Endpoint von außen erreichbar: $($a.name)") -Detail (& $T "Defender flags $($ext.Count) runtime endpoint(s) of this agent as externally connected$(if ($urls) { ": $urls" }). Conditional Access: $($a.caIdentity.status)." "Defender markiert $($ext.Count) Laufzeit-Endpoint(s) dieses Agents als extern erreichbar$(if ($urls) { ": $urls" }). Conditional Access: $($a.caIdentity.status).") -Recommendation (& $T 'Verify that the endpoint requires authentication and is covered by Conditional Access; remove endpoints that are not needed.' 'Prüfen, ob der Endpoint Authentifizierung verlangt und von Conditional Access erfasst ist; nicht benötigte Endpoints entfernen.') -Subject "ext|$id"))
        }
        # Dynamic Agent Risk (Entra ID Protection) vs. risk-based Conditional Access enforcement
        if ($a.agentId -and $a.riskState -in 'atRisk', 'confirmedCompromised' -and $a.riskLevel -in 'high', 'medium') {
            $riskPol = @($a.caIdentity.policies | Where-Object { $_.applies -and $_.state -eq 'Enabled' -and @($_.riskLevels | Where-Object { $_ -ieq $a.riskLevel }).Count })
            if (-not $riskPol.Count) {
                $sev = if ($a.riskLevel -eq 'high') { 'Critical' } else { 'High' }
                $f.Add((New-GapsioFinding -Severity $sev -Category 'AgentRisk' -Title (& $T "Risky agent without risk-based Conditional Access: $($a.name)" "Riskanter Agent ohne risikobasiertes Conditional Access: $($a.name)") `
                            -Detail (& $T "Entra ID Protection reports $($a.riskLevel) risk ($($a.riskState)) for $($a.name)$(if ($a.riskDetail) { " ($($a.riskDetail))" }), and no enabled Conditional Access policy enforces controls for $($a.riskLevel) agent risk." "Entra ID Protection meldet Risiko '$($a.riskLevel)' ($($a.riskState)) für $($a.name)$(if ($a.riskDetail) { " ($($a.riskDetail))" }), und keine aktive Conditional-Access-Richtlinie erzwingt Kontrollen für Agent-Risiko '$($a.riskLevel)'.") `
                            -Recommendation (& $T 'Investigate the agent in Entra ID Protection / Agent 365 and enable a Conditional Access policy that blocks high-risk agent identities.' 'Agent in Entra ID Protection / Agent 365 untersuchen und eine Conditional-Access-Richtlinie aktivieren, die Agent-Identitäten mit hohem Risiko blockiert.') -Subject "risk-noca|$id"))
            }
            else {
                $sev = if ($a.riskLevel -eq 'high') { 'High' } else { 'Medium' }
                $f.Add((New-GapsioFinding -Severity $sev -Category 'AgentRisk' -Title (& $T "Agent at $($a.riskLevel) risk: $($a.name)" "Agent mit Risiko '$($a.riskLevel)': $($a.name)") `
                            -Detail (& $T "Entra ID Protection reports $($a.riskLevel) risk ($($a.riskState)) for $($a.name)$(if ($a.riskDetail) { " ($($a.riskDetail))" }). Covered by risk-based policy: $(($riskPol | ForEach-Object name) -join ', ')." "Entra ID Protection meldet Risiko '$($a.riskLevel)' ($($a.riskState)) für $($a.name)$(if ($a.riskDetail) { " ($($a.riskDetail))" }). Abgedeckt durch risikobasierte Richtlinie: $(($riskPol | ForEach-Object name) -join ', ').") `
                            -Recommendation (& $T 'Review the agent risk detections and remediate or dismiss the risk.' 'Die Risiko-Erkennungen des Agents prüfen und das Risiko beheben oder verwerfen.') -Subject "risk|$id"))
            }
        }
        # High-risk write/admin permissions (blast radius) on an agent identity
        $hrp = @(Get-GapsioProp $a 'highRiskPermissions')
        if ($a.agentId -and $hrp.Count) {
            $weak = ($a.caIdentity.status -ne 'Protected') -or ($a.guardrails -eq 0)
            $sev = if ($weak) { 'High' } else { 'Medium' }
            $pList = ($hrp | Select-Object -First 8) -join ', '
            $f.Add((New-GapsioFinding -Severity $sev -Category 'AgentPermissions' -Title (& $T "Agent holds high-risk write/admin permissions: $($a.name)" "Agent besitzt weitreichende Schreib-/Admin-Rechte: $($a.name)") `
                        -Detail (& $T "$($a.name) holds $($hrp.Count) high-risk permission(s): $pList$(if ($hrp.Count -gt 8) { ', …' }). Conditional Access: $($a.caIdentity.status)$(if ($a.guardrails -eq 0) { '; Defender reports no guardrails' })." "$($a.name) besitzt $($hrp.Count) kritische Berechtigung(en): $pList$(if ($hrp.Count -gt 8) { ', …' }). Conditional Access: $($a.caIdentity.status)$(if ($a.guardrails -eq 0) { '; Defender meldet keine Guardrails' }).") `
                        -Recommendation (& $T 'Apply least privilege: replace broad ReadWrite/admin scopes with task-scoped permissions or time-bound Entra access packages, and enforce Conditional Access.' 'Least Privilege anwenden: breite ReadWrite-/Admin-Scopes durch aufgabenbezogene Rechte oder zeitlich begrenzte Entra-Zugriffspakete ersetzen und Conditional Access erzwingen.') -Subject "perm|$id"))
        }
        # Standing privileged Entra directory roles (Agent 365 / Entra Agent ID: agents should get just-in-time access)
        $standingRoles = @(@(Get-GapsioProp $a 'directoryRoles') | Where-Object { $_ -and $_.privileged -and $_.standing })
        if ($standingRoles.Count) {
            $rNames = @($standingRoles | ForEach-Object { [string]$_.role } | Sort-Object -Unique)
            $top = @($rNames | Where-Object { $_ -match '^(Global Administrator|Privileged Role Administrator)$' }).Count -gt 0
            $f.Add((New-GapsioFinding -Severity $(if ($top) { 'Critical' } else { 'High' }) -Category 'AgentPermissions' -Title (& $T "Agent holds a standing privileged Entra role: $($a.name)" "Agent besitzt dauerhaft eine privilegierte Entra-Rolle: $($a.name)") `
                        -Detail (& $T "$($a.name) is permanently assigned (not activated just in time via PIM): $($rNames -join ', '). A compromised or prompt-injected agent can use these rights at any time, without approval." "$($a.name) ist dauerhaft zugewiesen (nicht just in time über PIM aktiviert): $($rNames -join ', '). Ein kompromittierter oder per Prompt Injection manipulierter Agent kann diese Rechte jederzeit ohne Genehmigung nutzen.") `
                        -Recommendation (& $T 'Remove the role or replace it with an eligible, time-bound PIM assignment with approval; prefer task-scoped Graph permissions or administrative units over tenant-wide roles.' 'Rolle entfernen oder durch eine berechtigte, zeitlich begrenzte PIM-Zuweisung mit Genehmigung ersetzen; aufgabenbezogene Graph-Rechte oder Verwaltungseinheiten statt mandantenweiter Rollen bevorzugen.') -Subject "role|$id"))
        }
        # Inactive enabled agent (Action Center / lifecycle hygiene)
        if ($ActivityChecked -and $a.agentId -and $a.agentEnabled -and $null -ne $a.inactiveDays -and [int]$a.inactiveDays -ge $InactiveDays) {
            $when = if ($a.lastActive) { "last sign-in $($a.lastActive.Substring(0, [Math]::Min(10, $a.lastActive.Length)))" } else { "no recorded sign-in since creation ($($a.created.Substring(0, [Math]::Min(10, $a.created.Length))))" }
            $whenDe = if ($a.lastActive) { "letzte Anmeldung $($a.lastActive.Substring(0, [Math]::Min(10, $a.lastActive.Length)))" } else { "keine Anmeldung seit Erstellung ($($a.created.Substring(0, [Math]::Min(10, $a.created.Length))))" }
            $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'Accountability' -Title (& $T "Enabled agent inactive for $($a.inactiveDays) days: $($a.name)" "Aktiver Agent seit $($a.inactiveDays) Tagen inaktiv: $($a.name)") `
                        -Detail (& $T "$($a.name) is still enabled ($when) and retains its permissions and access." "$($a.name) ist weiterhin aktiviert ($whenDe) und behält seine Berechtigungen und Zugriffe.") `
                        -Recommendation (& $T 'Review with the sponsor and disable or retire unused agents (Agent 365 Action Center / Entra lifecycle policy).' 'Mit dem Sponsor prüfen und ungenutzte Agents deaktivieren oder stilllegen (Agent 365 Action Center / Entra-Lifecycle-Richtlinie).') -Subject "stale|$id"))
        }
    }

    # Local agents (endpoints)
    foreach ($a in @($Agents | Where-Object { $_.agentType -eq 'Local' })) {
        $dev = if ($a.device) { $a.device.name } else { '?' }
        $subj = "local|$($a.defenderAgentId)"
        if ($a.autoApprove) {
            $f.Add((New-GapsioFinding -Severity 'High' -Category 'LocalAgent' -Title (& $T "Local agent runs actions without confirmation: $($a.name)" "Lokaler Agent führt Aktionen ohne Bestätigung aus: $($a.name)") `
                        -Detail (& $T "$($a.name) on $dev ($($a.user)) has auto-approve enabled: tool calls, shell commands and file changes run without the user confirming them." "$($a.name) auf $dev ($($a.user)) hat Auto-Approve aktiviert: Tool-Aufrufe, Shell-Befehle und Dateiänderungen laufen ohne Bestätigung durch den Benutzer.") `
                        -Recommendation (& $T 'Disable auto-approve or restrict it to read-only tools; enforce this through the vendor''s managed settings.' 'Auto-Approve abschalten oder auf lesende Werkzeuge beschränken; über die verwalteten Einstellungen des Herstellers erzwingen.') -Subject "$subj|auto" -DeviceId $a.device.id -DeviceName $dev))
        }
        $unpinned = @($a.mcpServers | Where-Object { $_.unpinned })
        if ($unpinned.Count) {
            $list = ($unpinned | ForEach-Object { "$($_.name) ($($_.command))" }) -join '; '
            $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'LocalAgent' -Title (& $T "MCP server loaded unpinned from a public registry: $($a.name)" "MCP-Server ohne feste Version aus öffentlicher Paketquelle: $($a.name)") `
                        -Detail (& $T "On $dev the agent starts MCP servers that are downloaded at run time without a pinned version: $list. A compromised package update runs immediately with the user's rights." "Auf $dev startet der Agent MCP-Server, die zur Laufzeit ohne feste Version geladen werden: $list. Ein kompromittiertes Paket-Update läuft sofort mit den Rechten des Benutzers.") `
                        -Recommendation (& $T 'Pin MCP servers to a version (or install them from an internal registry) and allow-list approved servers.' 'MCP-Server auf eine Version festlegen (bzw. aus interner Paketquelle installieren) und freigegebene Server per Allow-List erzwingen.') -Subject "$subj|mcp" -DeviceId $a.device.id -DeviceName $dev))
        }
        if ($a.trustedProcess -eq $false) {
            $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'LocalAgent' -Title (& $T "Local agent from an untrusted process: $($a.name)" "Lokaler Agent aus nicht vertrauenswürdigem Prozess: $($a.name)") `
                        -Detail (& $T "Defender does not classify the process '$($a.process)' on $dev as trusted." "Defender stuft den Prozess '$($a.process)' auf $dev nicht als vertrauenswürdig ein.") `
                        -Recommendation (& $T 'Verify the origin and signature of the agent; block it if it is not approved.' 'Herkunft und Signatur des Agents prüfen; nicht freigegebene Agents blockieren.') -Subject "$subj|trust" -DeviceId $a.device.id -DeviceName $dev))
        }
        $d = $a.device
        if ($d -and ($d.tamper -eq 'BAD' -or [int]$d.localExclusions -gt 0)) {
            $why = @()
            if ($d.tamper -eq 'BAD') { $why += , @('Tamper Protection off', 'Tamper Protection aus') }
            if ([int]$d.localExclusions -gt 0) { $why += , @("$($d.localExclusions) local exclusion(s)", "$($d.localExclusions) lokale Exclusion(s)") }
            $f.Add((New-GapsioFinding -Severity $(if ($a.autoApprove) { 'Critical' } else { 'High' }) -Category 'Combined' -Title (& $T "Local agent on a weakened device: $($a.name)" "Lokaler Agent auf geschwächtem Gerät: $($a.name)") `
                        -Detail (& $T "$($a.name) runs on $dev, which has: $(($why | ForEach-Object { $_[0] }) -join ', ')$(if ($a.autoApprove) { ', and the agent runs actions without confirmation' }). Whatever the agent downloads or executes may not be detected." `
                            "$($a.name) läuft auf $dev mit: $(($why | ForEach-Object { $_[1] }) -join ', ')$(if ($a.autoApprove) { ', und der Agent führt Aktionen ohne Bestätigung aus' }). Was der Agent lädt oder ausführt, wird unter Umständen nicht erkannt.") `
                        -Recommendation (& $T 'Fix the device first (Tamper Protection, remove local exclusions), then allow the agent again.' 'Zuerst das Gerät absichern (Tamper Protection, lokale Exclusions entfernen), dann den Agent wieder zulassen.') -Subject "$subj|device" -DeviceId $d.id -DeviceName $dev))
        }
    }
    # Defender runtime protection for AI agents (prompt injection): devices that host local agents and get no
    # protecting policy. One finding per state with the devices – a device often runs several agents.
    $localAgents = @($Agents | Where-Object { $_.agentType -eq 'Local' -and $_.device -and $_.device.id })
    $devList = { param($group) ((@($group | ForEach-Object { "$($_.Name) ($($_.Count))" }) | Select-Object -First 10) -join ', ') + $(if (@($group).Count -gt 10) { ', …' } else { '' }) }
    $unprotected = @($localAgents | Where-Object { $_.device.runtimeProtection -in 'NotConfigured', 'Off', 'Conflict' })
    if ($unprotected.Count) {
        $byDev = @($unprotected | Group-Object { [string]$_.device.name } | Sort-Object Name)
        $auto = @($unprotected | Where-Object { $_.autoApprove }).Count
        $conflict = @($unprotected | Where-Object { $_.device.runtimeProtection -eq 'Conflict' } | ForEach-Object { [string]$_.device.name } | Sort-Object -Unique)
        $f.Add((New-GapsioFinding -Severity $(if ($auto) { 'High' } else { 'Medium' }) -Category 'LocalAgent' `
                    -Title (& $T "$($byDev.Count) Windows device(s) run local AI agents without Defender runtime protection" "$($byDev.Count) Windows-Gerät(e) mit lokalen KI-Agents ohne Defender-Laufzeitschutz") `
                    -Detail (& $T "No assigned policy turns on Defender's runtime protection for AI agents on these devices (device and number of agents): $(& $devList $byDev). Files, web pages and tool output an agent reads can carry hidden instructions; without the protection nothing stops the agent from acting on them.$(if ($auto) { " $auto agent(s) there run actions without confirmation." })$(if ($conflict.Count) { " Policies with different modes reach $($conflict -join ', ') – Intune then applies none." }) This is the value set by policy; a value set locally on the device is not visible." `
                        "Auf diesen Geräten schaltet keine zugewiesene Richtlinie den Defender-Laufzeitschutz für KI-Agents ein (Gerät und Anzahl Agents): $(& $devList $byDev). Dateien, Webseiten und Tool-Ausgaben, die ein Agent liest, können versteckte Anweisungen enthalten; ohne den Schutz hält nichts den Agent davon ab, sie auszuführen.$(if ($auto) { " $auto Agent(s) dort führen Aktionen ohne Bestätigung aus." })$(if ($conflict.Count) { " Auf $($conflict -join ', ') treffen Richtlinien mit unterschiedlichen Modi – Intune wendet dann keine an." }) Das ist der per Richtlinie gesetzte Wert; ein lokal am Gerät gesetzter Wert ist nicht sichtbar.") `
                    -Recommendation (& $T "Assign the Intune antivirus profile 'Microsoft Defender AI agent runtime protection' (Ai Agent Protection) to these devices: audit first, then block. It covers the agents Microsoft lists as supported (e.g. Claude Code, GitHub Copilot CLI); needs Defender for Endpoint Plan 2 and Defender Antivirus in active mode." "Das Intune-Antivirus-Profil 'Microsoft Defender AI agent runtime protection' (Ai Agent Protection) diesen Geräten zuweisen: zuerst Audit, dann Block. Es deckt die von Microsoft als unterstützt gelisteten Agents ab (z. B. Claude Code, GitHub Copilot CLI); benötigt Defender for Endpoint Plan 2 und Defender Antivirus im aktiven Modus.") `
                    -Subject 'local|runtime-off' -StableKey))
    }
    $auditOnly = @($localAgents | Where-Object { $_.device.runtimeProtection -eq 'Audit' })
    if ($auditOnly.Count) {
        $byDev = @($auditOnly | Group-Object { [string]$_.device.name } | Sort-Object Name)
        $f.Add((New-GapsioFinding -Severity 'Low' -Category 'LocalAgent' `
                    -Title (& $T "Runtime protection for AI agents only audits on $($byDev.Count) device(s) with local agents" "Laufzeitschutz für KI-Agents nur im Audit-Modus auf $($byDev.Count) Gerät(en) mit lokalen Agents") `
                    -Detail (& $T "The policy for these devices sets audit mode (device and number of agents): $(& $devList $byDev). Defender reports a detected prompt injection, but the agent action continues." "Die Richtlinie für diese Geräte setzt den Audit-Modus (Gerät und Anzahl Agents): $(& $devList $byDev). Defender meldet eine erkannte Prompt Injection, die Aktion des Agents läuft aber weiter.") `
                    -Recommendation (& $T "Review the 'Suspicious AI prompt injection' alerts of the audit phase and switch the policy to block." "Die Alerts 'Suspicious AI prompt injection' der Audit-Phase prüfen und die Richtlinie auf Block stellen.") `
                    -Subject 'local|runtime-audit' -StableKey))
    }
    # Local agents without Entra Agent ID (Ignite 2026: Defender + Global Secure Access assign Entra Agent ID to supported local agents)
    # Raised only when the tenant already uses Entra Agent ID ($withId.Count -gt 0), avoiding noise in tenants without the licence.
    $localNoEntra = if ($withId.Count) { @($Agents | Where-Object { $_.agentType -eq 'Local' -and -not $_.agentId -and $_.name -match '(?i)claude\s*code|copilot\s*cli|github\s*copilot' }) } else { @() }
    if ($localNoEntra.Count) {
        $byName = @($localNoEntra | Group-Object { [string]$_.name } | Sort-Object Name)
        $f.Add((New-GapsioFinding -Severity 'Low' -Category 'LocalAgent' `
                    -Title (& $T "$($localNoEntra.Count) supported local AI agent(s) run without an Entra Agent ID" "$($localNoEntra.Count) unterstützte(r) lokale(r) KI-Agent(s) ohne Entra Agent ID") `
                    -Detail (& $T "Supported local agents ($(& $devList $byName)) run purely in the user's context without their own Entra Agent ID. Agent activity cannot be separated from human activity or governed by agent Conditional Access." "Unterstützte lokale Agents ($(& $devList $byName)) laufen rein im Benutzerkontext ohne eigene Entra Agent ID. Agent-Aktivität lässt sich so nicht von menschlicher Aktivität trennen oder per Agent-Conditional-Access steuern.") `
                    -Recommendation (& $T 'Enable local agent identity assignment in Microsoft Entra Agent ID / Global Secure Access so supported local agents receive their own identity.' 'Die Identitätszuweisung für lokale Agents in Microsoft Entra Agent ID / Global Secure Access aktivieren, damit unterstützte lokale Agents eine eigene Identität erhalten.') `
                    -Subject 'local|no-entra-id' -StableKey))
    }
    # Device code flow: local coding agents and CLIs sign in with it, and it is the most abused flow for phishing
    # (Storm-2372, Ignite 2026 guidance). Only rated when local agents exist and the CA policies could be read.
    $localAll = @($Agents | Where-Object { $_.agentType -eq 'Local' })
    if ($localAll.Count -and $null -ne $CaPolicies -and -not $SecurityDefaults) {
        $dcp = @(Get-GapsioDeviceCodeCa -Policies $CaPolicies)
        $dcEnabled = @($dcp | Where-Object { $_.state -eq 'Enabled' })
        if (-not $dcEnabled.Count) {
            $ro = @($dcp | Where-Object { $_.state -eq 'ReportOnly' })
            $f.Add((New-GapsioFinding -Severity $(if ($ro.Count) { 'Low' } else { 'Medium' }) -Category 'ConditionalAccess' `
                        -Title (& $T 'Device code flow is not blocked by Conditional Access' 'Gerätecode-Flow wird nicht per Conditional Access blockiert') `
                        -Detail (& $T "$($localAll.Count) local AI agent(s) run in this tenant, and no enabled Conditional Access policy blocks the device code flow$(if ($ro.Count) { " (report-only: $(($ro | ForEach-Object name) -join ', '))" }). Device code phishing hands an attacker a token for the user – coding agents and CLI tools make the prompt look familiar." "In diesem Mandanten laufen $($localAll.Count) lokale KI-Agent(s), und keine aktive Conditional-Access-Richtlinie blockiert den Gerätecode-Flow$(if ($ro.Count) { " (Report-only: $(($ro | ForEach-Object name) -join ', '))" }). Gerätecode-Phishing verschafft einem Angreifer ein Token des Benutzers – Coding-Agents und CLI-Werkzeuge lassen die Abfrage vertraut wirken.") `
                        -Recommendation (& $T 'Create a Conditional Access policy for all users with Authentication flows > Device code flow > Block; exclude only the accounts and devices that really need it (e.g. meeting-room devices).' 'Conditional-Access-Richtlinie für alle Benutzer mit Authentifizierungsflows > Gerätecode-Flow > Blockieren anlegen; nur Konten und Geräte ausnehmen, die ihn wirklich brauchen (z. B. Besprechungsraum-Geräte).') `
                        -Subject 'local|device-code' -StableKey))
        }
    }
    # Intune software compliance (preview): restricted software makes a Windows device noncompliant, so Conditional
    # Access with "require compliant device" keeps unapproved local agents away from corporate data.
    $localWin = @($localAll | Where-Object { $_.device -and [string]$_.device.os -match '(?i)windows' })
    if ($localWin.Count -and $null -ne $SoftwareCompliance) {
        $swAssigned = @($SoftwareCompliance | Where-Object { $_ -and $_.assigned })
        if (-not $swAssigned.Count) {
            $f.Add((New-GapsioFinding -Severity 'Low' -Category 'LocalAgent' `
                        -Title (& $T 'No Intune software compliance policy restricts local AI agents' 'Keine Intune-Software-Compliance-Richtlinie beschränkt lokale KI-Agents') `
                        -Detail (& $T "$($localWin.Count) local AI agent(s) run on Windows devices, and no assigned Intune compliance policy lists restricted software$(if (@($SoftwareCompliance).Count) { ' (a policy exists but is not assigned)' }). Unapproved agents therefore do not affect device compliance or Conditional Access." "$($localWin.Count) lokale KI-Agent(s) laufen auf Windows-Geräten, und keine zugewiesene Intune-Compliance-Richtlinie führt eingeschränkte Software$(if (@($SoftwareCompliance).Count) { ' (eine Richtlinie existiert, ist aber nicht zugewiesen)' }). Nicht freigegebene Agents wirken sich so weder auf die Gerätekonformität noch auf Conditional Access aus.") `
                        -Recommendation (& $T 'Create a Windows software compliance policy (Intune, preview) with the unapproved agents as restricted software (MSI product code or package family name), assign it, and require a compliant device in Conditional Access.' 'Windows-Software-Compliance-Richtlinie (Intune, Vorschau) mit den nicht freigegebenen Agents als eingeschränkte Software (MSI-Produktcode oder Paketfamilienname) anlegen, zuweisen und in Conditional Access ein konformes Gerät verlangen.') `
                        -Subject 'local|no-sw-compliance' -StableKey))
        }
    }
    # Aggregated MCP server findings: unencrypted remote HTTP endpoints
    $unencMcp = @($McpInventory | Where-Object { $_ -and $_.unencrypted })
    if ($unencMcp.Count) {
        $mList = (@($unencMcp | Select-Object -First 8 | ForEach-Object { "$($_.name) ($($_.endpoint), $($_.agentCount) agent(s))" })) -join '; '
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'McpServer' `
                    -Title (& $T "$($unencMcp.Count) remote MCP server(s) use unencrypted HTTP" "$($unencMcp.Count) Remote-MCP-Server nutzen unverschlüsseltes HTTP") `
                    -Detail (& $T "Agents connect to remote MCP servers over plain HTTP: $mList. Prompts, tool arguments and enterprise data sent to these servers are unprotected in transit." "Agents verbinden sich über unverschlüsseltes HTTP mit Remote-MCP-Servern: $mList. Prompts, Tool-Argumente und Unternehmensdaten werden ungeschützt übertragen.") `
                    -Recommendation (& $T 'Switch remote MCP servers to HTTPS with authentication or block unencrypted endpoints via Agent 365 Tools Governance / Global Secure Access MCP Firewall.' 'Remote-MCP-Server auf HTTPS mit Authentifizierung umstellen oder unverschlüsselte Endpunkte über Agent 365 Tools Governance / Global Secure Access MCP Firewall blockieren.') `
                    -Subject 'mcp|unencrypted' -StableKey))
    }
    # Entra ID Hard Deletion Protection (public preview): critical agent identities without 7-day soft-delete guard
    if ($HardDeletion -and $HardDeletion.Count) {
        $unprotHd = @($cloud | Where-Object { $_.agentId -and $_.agentEnabled -ne $false -and $HardDeletion.ContainsKey(([string]$_.agentId).ToLowerInvariant()) -and -not $HardDeletion[([string]$_.agentId).ToLowerInvariant()] })
        if ($unprotHd.Count) {
            $privHd = @($unprotHd | Where-Object { @(Get-GapsioProp $_ 'highRiskPermissions').Count -gt 0 -or @(@(Get-GapsioProp $_ 'directoryRoles') | Where-Object { $_ -and $_.privileged }).Count -gt 0 })
            $sev = if ($privHd.Count) { 'Medium' } else { 'Low' }
            $aList = (@($unprotHd | Sort-Object { [string]$_.name } | Select-Object -First 8 | ForEach-Object { $_.name })) -join ', '
            if ($unprotHd.Count -gt 8) { $aList += ', …' }
            $f.Add((New-GapsioFinding -Severity $sev -Category 'Accountability' `
                        -Title (& $T "$($unprotHd.Count) AI agent identity(ies) lack Entra Hard Deletion Protection" "$($unprotHd.Count) KI-Agent-Identität(en) ohne Entra Hard Deletion Protection") `
                        -Detail (& $T "isHardDeleteProtectionEnabled is false for enabled cloud agent identities: $aList. Without Entra Hard Deletion Protection (public preview), an accidental or malicious delete can permanently purge the agent identity without the mandatory 7-day recycle-bin protection window." `
                            "Für aktive Cloud-Agent-Identitäten ist isHardDeleteProtectionEnabled nicht gesetzt: $aList. Ohne Entra Hard Deletion Protection (Public Preview) fehlt die verbindliche 7-Tage-Löschsperre im Papierkorb, sodass kritische Agent-Identitäten sofort unwiderruflich gelöscht werden können.") `
                        -Recommendation (& $T 'Enable Hard Deletion Protection (PATCH /beta/servicePrincipals/{id} with isHardDeleteProtectionEnabled=true) on critical and privileged AI agent identities.' 'Hard Deletion Protection (PATCH /beta/servicePrincipals/{id} mit isHardDeleteProtectionEnabled=true) für kritische und privilegierte KI-Agent-Identitäten aktivieren.') `
                        -Subject 'agent|no-hard-delete-protection' -StableKey))
        }
    }
    @($f | Sort-Object { $script:GapsioSeverityOrder[$_.severity] }, category, { Get-GapsioProp $_.title 'en' })
}

$script:GapsioHardDeleteStatus = 'Unknown'
function Get-GapsioAgentHardDeletion {
    <#
    .SYNOPSIS
    Reads isHardDeleteProtectionEnabled (Entra ID Hard Deletion Protection, Graph beta) for enabled cloud agent
    identities. Optional preview property – stops cleanly when unavailable (403/400/404) without noise.
    #>
    param([object[]]$Identities)
    $map = @{}
    $list = @($Identities | Where-Object { $_ -and $_.id -and $_.accountEnabled -ne $false })
    if (-not $list.Count) { $script:GapsioHardDeleteStatus = 'NotNeeded'; return $map }
    $script:GapsioHardDeleteStatus = 'NotAvailable'
    $anySeen = $false
    foreach ($i in ($list | Select-Object -First 100)) {
        $id = [string]$i.id
        try {
            $sp = Invoke-GapsioGraph -Beta -Path "servicePrincipals/${id}?`$select=id,isHardDeleteProtectionEnabled"
            if ($sp -and $sp.PSObject.Properties['isHardDeleteProtectionEnabled'] -and $null -ne $sp.isHardDeleteProtectionEnabled) {
                $map[$id.ToLowerInvariant()] = [bool]$sp.isHardDeleteProtectionEnabled
                $anySeen = $true
            }
        }
        catch {
            if (Test-GapsioHttpStatus $_ @('403', '401', '400', '404')) { break }
        }
    }
    if ($anySeen) { $script:GapsioHardDeleteStatus = 'Available' }
    $map
}

function Invoke-GapsioAgentsCollection {
    <#
    .SYNOPSIS
    Full run of the agents module; writes the snapshot and drift to storage.
    #>
    Reset-GapsioWarnings
    $started = [DateTime]::UtcNow
    Write-Information "Gapsio agents: start $($started.ToString('o'))" -InformationAction Continue

    $dir = Get-GapsioAgentDirectory
    $reg = Get-GapsioAgentRegistry
    $ai = Get-GapsioAgentsInfo
    $ca = Get-GapsioCaPolicies
    $risky = Get-GapsioRiskyAgents
    $perms = Get-GapsioAgentPermissions -Identities $dir.Identities
    $activity = Get-GapsioAgentActivity -Identities $dir.Identities -Users $dir.Users
    $inactiveDays = 60
    $cfgDays = Get-GapsioSetting -Name 'GAPSIO_AGENT_INACTIVE_DAYS'
    if ($cfgDays -and $cfgDays -match '^\d+$' -and [int]$cfgDays -gt 0) { $inactiveDays = [int]$cfgDays }

    # Device state from the endpoint module (paged device collection) – only for the devices that host local agents
    $epDevices = @{}
    try {
        $ep = Get-GapsioBlob -Container 'state' -Name 'endpoint-latest.json'
        $inline = @{}; foreach ($d in @(Get-GapsioProp $ep 'devices')) { if ($d -and $d.deviceId) { $inline[[string]$d.deviceId] = $d } }   # snapshots of older versions
        $ix = if (-not $inline.Count -and (Get-GapsioPagedMeta -Module 'endpoint' -Name 'devices')) { Get-GapsioPagedIndexRaw -Module 'endpoint' -Name 'devices' } else { $null }
        $epDevices = Resolve-GapsioAgentDevices -AgentsInfo $ai -Index $ix -Inline $inline
    }
    catch { Add-GapsioWarning "Local agents: the device state of the endpoint module could not be read: $($_.Exception.Message)" }

    $rolePrincipals = @($dir.Identities | ForEach-Object { [string]$_.id }) + @($dir.Users | ForEach-Object { [string]$_.id })
    $roles = Get-GapsioAgentDirectoryRoles -PrincipalIds $rolePrincipals
    $hardDel = Get-GapsioAgentHardDeletion -Identities $dir.Identities
    $agents = Get-GapsioAgentInventory -Directory $dir -Registry $reg -AgentsInfo $ai -Ca $ca -EndpointDevices $epDevices -RiskyAgents $risky -AgentPermissions $perms -AgentActivity $activity -DirectoryRoles $roles
    $mcpInventory = Get-GapsioMcpInventory -Agents $agents
    $policies = Get-GapsioAgentPolicySummary -Policies $ca.Policies -Agents $agents
    $script:GapsioSoftwareComplianceStatus = 'NotNeeded'
    $sw = if (@($agents | Where-Object { $_.agentType -eq 'Local' -and $_.device -and [string]$_.device.os -match '(?i)windows' }).Count) { Get-GapsioSoftwareCompliance } else { $null }
    $findings = Get-GapsioAgentFindings -Agents $agents -PolicySummary $policies -SecurityDefaults $ca.SecurityDefaults -McpInventory $mcpInventory -ActivityChecked ($script:GapsioAgentActivityStatus -eq 'Available') -InactiveDays $inactiveDays `
        -CaPolicies $(if ($ca.Read) { , @($ca.Policies) } else { $null }) -SoftwareCompliance $(if ($null -ne $sw) { , @($sw) } else { $null }) -HardDeletion $hardDel

    $blueprints = foreach ($b in $dir.Blueprints) {
        $n = @($agents | Where-Object { $_.blueprintAppId -eq $b.appId }).Count
        [pscustomobject]@{ key = Get-GapsioHash "bp|$($b.id)"; fp = Get-GapsioHash "$($b.displayName)|$n"; label = New-GapsioText "Blueprint $($b.displayName)" "Blueprint $($b.displayName)"; state = "$n agent(s)"
            id = [string]$b.id; appId = [string]$b.appId; name = [string]$b.displayName; publisher = [string](Get-GapsioProp $b 'publisherDomain'); agents = $n
            hasPrincipal = [bool]$(@($dir.BlueprintPrincipals | Where-Object { $_.appId -eq $b.appId }).Count); created = [string](Get-GapsioProp $b 'createdDateTime') }
    }
    $sevCount = [ordered]@{}
    foreach ($s in 'Critical', 'High', 'Medium', 'Low') { $sevCount[$s] = @($findings | Where-Object { $_.severity -eq $s }).Count }
    $cloud = @($agents | Where-Object { $_.agentType -ne 'Local' })
    $local = @($agents | Where-Object { $_.agentType -eq 'Local' })
    $snapshot = [ordered]@{
        module                 = 'agents'
        version                = (Get-GapsioVersion)
        generatedAt            = [DateTime]::UtcNow.ToString('o')
        tenantId               = Get-GapsioSetting -Name 'GAPSIO_TENANT_ID'
        securityDefaults       = $ca.SecurityDefaults
        registryStatus         = $script:GapsioAgentRegistryStatus
        registrySource         = $script:GapsioAgentRegistrySource
        registryNote           = $script:GapsioAgentRegistryNote
        riskyAgentsStatus      = $script:GapsioRiskyAgentsStatus
        agentPermissionsStatus = $script:GapsioAgentPermissionsStatus
        agentActivityStatus    = $script:GapsioAgentActivityStatus
        agentRolesStatus       = $script:GapsioAgentRolesStatus
        softwareComplianceStatus = $script:GapsioSoftwareComplianceStatus
        hardDeletionStatus     = $script:GapsioHardDeleteStatus
        summary                = [ordered]@{
            agents                   = @($agents).Count
            cloudAgents              = $cloud.Count
            thirdPartyAgents         = @($cloud | Where-Object { $_.platformCategory -eq 'ThirdParty' }).Count
            localAgents              = $local.Count
            localWithEntraId         = @($local | Where-Object { $_.agentId }).Count
            localDevices             = @($local | ForEach-Object { $_.device.id } | Where-Object { $_ } | Select-Object -Unique).Count
            localAutoApprove         = @($local | Where-Object { $_.autoApprove }).Count
            localNoRuntimeProtection = @($local | Where-Object { $_.device -and $_.device.runtimeProtection -in 'NotConfigured', 'Off', 'Conflict' } | ForEach-Object { $_.device.id } | Select-Object -Unique).Count
            withEntraId              = @($agents | Where-Object { $_.agentId }).Count
            agentUsers               = @($agents | Where-Object { $_.agentUserId }).Count
            blueprints               = @($dir.Blueprints).Count
            identitiesCovered        = @($agents | Where-Object { $_.agentId -and $_.caIdentity.status -eq 'Protected' }).Count
            identitiesOpen           = @($agents | Where-Object { $_.agentId -and $_.caIdentity.status -ne 'Protected' }).Count
            usersCovered             = @($agents | Where-Object { $_.caUser -and $_.caUser.status -eq 'Protected' }).Count
            usersOpen                = @($agents | Where-Object { $_.caUser -and $_.caUser.status -ne 'Protected' }).Count
            withoutEntraId           = @($cloud | Where-Object { -not $_.agentId -and -not $_.agentUserId }).Count
            riskyAgents              = @($agents | Where-Object { $_.riskState -in 'atRisk', 'confirmedCompromised' -and $_.riskLevel -in 'high', 'medium' }).Count
            highRiskPermAgents       = @($agents | Where-Object { @(Get-GapsioProp $_ 'highRiskPermissions').Count -gt 0 }).Count
            privilegedRoleAgents     = @($agents | Where-Object { @(@(Get-GapsioProp $_ 'directoryRoles') | Where-Object { $_ -and $_.privileged -and $_.standing }).Count -gt 0 }).Count
            inactiveAgents           = @($agents | Where-Object { $_.agentId -and $_.agentEnabled -and $null -ne $_.inactiveDays -and [int]$_.inactiveDays -ge $inactiveDays }).Count
            mcpServers               = @($mcpInventory).Count
            mcpUnpinned              = @($mcpInventory | Where-Object { $_.unpinned }).Count
            mcpUnencrypted           = @($mcpInventory | Where-Object { $_.unencrypted }).Count
            caPolicies               = @($policies).Count
            findings                 = $sevCount
        }
        agents                 = @($agents)
        blueprints             = @($blueprints)
        policies               = @($policies)
        mcpServers             = @($mcpInventory)
        findings               = @($findings)
        warnings               = @(Get-GapsioWarnings)
    }
    $r = Save-GapsioSnapshot -Module 'agents' -Snapshot $snapshot -Collections @('agents', 'blueprints', 'policies', 'mcpServers', 'findings') -Started $started
    Write-Information "Gapsio agents: done, $($r.changes) change(s), $($r.warnings) warning(s)." -InformationAction Continue
    $r
}
