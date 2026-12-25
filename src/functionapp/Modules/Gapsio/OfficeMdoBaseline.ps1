#Requires -Version 7.2
<#
    Defender for Office 365 policy baseline (opt-in, feature flag 'exo' in GAPSIO_FEATURES, setup feature OfficePolicies).

    Reads the EOP / Defender for Office 365 policy configuration through the Exchange Online admin API – the REST
    endpoint the official Exchange Online PowerShell V3 module uses (POST <base>/adminapi/beta/<tenant>/InvokeCommand,
    body {"CmdletInput":{"CmdletName":…,"Parameters":{}}}, app-only token for https://outlook.office365.com).
    The identity needs the application permission Exchange.ManageAsApp plus an Entra role that limits it to reading
    (Global Reader). The beta endpoint is not formally documented: every failure is a warning and the section state
    'unavailable' – never a failed run. Only the Get- cmdlets on the allow-list below can ever be sent.

    The settings are compared with config/mdo-baseline.json (Microsoft's Standard/Strict recommendations).
#>

# Read-only: the only cmdlets Gapsio may send to Exchange Online. Anything else is refused before a request is made.
$script:GapsioExoCmdlets = @(
    'Get-AcceptedDomain', 'Get-AntiPhishPolicy', 'Get-AntiPhishRule', 'Get-AtpPolicyForO365', 'Get-ATPProtectionPolicyRule',
    'Get-DkimSigningConfig', 'Get-EOPProtectionPolicyRule', 'Get-ExternalInOutlook', 'Get-HostedContentFilterPolicy',
    'Get-HostedContentFilterRule', 'Get-HostedOutboundSpamFilterPolicy', 'Get-HostedOutboundSpamFilterRule',
    'Get-MalwareFilterPolicy', 'Get-MalwareFilterRule', 'Get-OrganizationConfig', 'Get-ReportSubmissionPolicy',
    'Get-SafeAttachmentPolicy', 'Get-SafeAttachmentRule', 'Get-SafeLinksPolicy', 'Get-SafeLinksRule', 'Get-TransportRule'
)
# Exchange Online admin API hosts per cloud (Learn: Exchange Online Admin API – supported environments and base URLs)
$script:GapsioExoHosts = @('outlook.office365.com', 'outlook.office365.us', 'outlook-dod.office365.us', 'outlook.office365.cn')
# Routing key for app-only calls: the organisation's system mailbox; the GUID is the same in every tenant
$script:GapsioExoSystemMailbox = 'SystemMailbox{bb558c35-97f1-4cb9-8ff7-d53741dc928c}'
$script:GapsioExoMaxPages = 50

function Test-GapsioExoCmdletAllowed {
    <#
    .SYNOPSIS
    True only for the read-only Get- cmdlets on Gapsio's allow-list.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Name)
    if (-not $Name -or $Name -cnotmatch '^Get-[A-Za-z0-9]+$') { return $false }
    [bool]($script:GapsioExoCmdlets | Where-Object { $_ -eq $Name })
}

function Get-GapsioExoBaseUrl {
    <#
    .SYNOPSIS
    Base URL of the Exchange Online admin API (GAPSIO_EXO_BASE_URL, default https://outlook.office365.com). Only the
    documented Exchange Online hosts are accepted – the request carries a bearer token.
    #>
    [CmdletBinding()]
    param()
    $raw = [string](Get-GapsioSetting -Name 'GAPSIO_EXO_BASE_URL' -Default 'https://outlook.office365.com')
    $u = $null
    if (-not [uri]::TryCreate($raw.TrimEnd('/'), [UriKind]::Absolute, [ref]$u) -or $u.Scheme -ne 'https' -or $script:GapsioExoHosts -notcontains $u.Host.ToLowerInvariant()) {
        throw "GAPSIO_EXO_BASE_URL '$raw' is not an Exchange Online admin API host ($($script:GapsioExoHosts -join ', '))."
    }
    "https://$($u.Host.ToLowerInvariant())"
}

function Invoke-GapsioExoCommand {
    <#
    .SYNOPSIS
    Runs one read-only Exchange Online cmdlet through the admin API and returns all result objects (follows
    @odata.nextLink on the same host). Throws for cmdlets that are not on the allow-list – before any request.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Cmdlet, [hashtable]$Parameters = @{})
    if (-not (Test-GapsioExoCmdletAllowed -Name $Cmdlet)) {
        throw "Gapsio is read-only: the Exchange Online cmdlet '$Cmdlet' is not on the allow-list and was not sent."
    }
    $base = Get-GapsioExoBaseUrl
    $tenant = [string](Get-GapsioSetting -Name 'GAPSIO_TENANT_ID')
    if ($tenant -notmatch '^[0-9a-fA-F-]{36}$') { throw 'GAPSIO_TENANT_ID is not set – the Exchange Online admin API needs the tenant ID.' }
    $uri = "$base/adminapi/beta/$tenant/InvokeCommand"
    $headers = @{
        'X-CmdletName'        = $Cmdlet
        'X-ResponseFormat'    = 'json'
        'X-ClientApplication' = 'Gapsio'
        'X-AnchorMailbox'     = "APP:$($script:GapsioExoSystemMailbox)@$tenant"
        'Prefer'              = 'odata.maxpagesize=1000'
    }
    $body = @{ CmdletInput = @{ CmdletName = $Cmdlet; Parameters = $Parameters } }
    $baseHost = ([uri]$base).Host
    $items = [System.Collections.Generic.List[object]]::new()
    $pages = 0
    while ($uri) {
        $pages++
        $r = Invoke-GapsioRest -Uri $uri -Method 'POST' -Body $body -Resource $base -Headers $headers -MaxRetries 3
        if ($r -and $r.PSObject.Properties['value']) { foreach ($i in @($r.value)) { if ($null -ne $i) { $items.Add($i) } } }
        elseif ($r -and $r -isnot [string]) { $items.Add($r) }
        $uri = $null
        $next = if ($r -and $r.PSObject.Properties['@odata.nextLink']) { [string]$r.'@odata.nextLink' } else { $null }
        if ($next) {
            $u = $null
            if (-not [uri]::TryCreate($next, [UriKind]::Absolute, [ref]$u) -or $u.Scheme -ne 'https' -or $u.Host -ne $baseHost) { throw "unexpected paging link to '$(if ($u) { $u.Host } else { 'invalid URI' })'" }
            if ($pages -ge $script:GapsioExoMaxPages) { Add-GapsioWarning "Exchange Online $Cmdlet`: stopped after $pages pages."; break }
            $uri = $next
        }
    }
    $items.ToArray()
}

function Get-GapsioExoFailure {
    <#
    .SYNOPSIS
    Classifies a failed admin API call: @{ status = 'unavailable'; reason; fatal }. fatal = no further call can work
    (401: the token has no Exchange.ManageAsApp or the identity has no Entra role).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Exception, [string]$Cmdlet)
    $msg = [string]$Exception.Message
    $status = $Exception.Data['Status']
    if (-not $status -and $msg -match '^HTTP (\d{3})\b') { $status = [int]$Matches[1] }
    $short = ($msg -split ' :: ')[0]
    $reason = switch ($status) {
        401 { "HTTP 401 – the identity cannot sign in to the Exchange Online admin API: the application permission Exchange.ManageAsApp (Office 365 Exchange Online) or the Entra role Global Reader is missing, or was granted after the current token was issued. Re-run ./setup/Grant-GapsioPermissions.ps1 with the feature OfficePolicies. [$short]" }
        403 { "HTTP 403 – $Cmdlet is not covered by the identity's Exchange Online role (Gapsio needs the Entra role Global Reader). [$short]" }
        400 { if ($msg -match 'not recognized|isn''t recognized|CommandNotFound|is not present|not available') { "$Cmdlet is not available in this tenant (feature not licensed)." } else { "HTTP 400 for $Cmdlet – the undocumented admin API endpoint did not accept the call. [$short]" } }
        404 { "HTTP 404 – the Exchange Online admin API endpoint was not found for $Cmdlet (the undocumented endpoint may have changed). [$short]" }
        default { if ($msg -match 'allow-list') { $msg } else { "$Cmdlet failed: $short" } }
    }
    [ordered]@{ status = 'unavailable'; reason = $reason; fatal = ($status -eq 401 -or $msg -match 'GAPSIO_TENANT_ID|GAPSIO_EXO_BASE_URL|Managed identity not available') }
}

function Get-GapsioMdoBaseline {
    <#
    .SYNOPSIS
    Loads the Defender for Office 365 policy baseline: the customer's own version from storage
    (config/mdo-baseline.json), otherwise the shipped one.
    #>
    [CmdletBinding()]
    param()
    $custom = $null
    try { $custom = Get-GapsioBlob -Container 'config' -Name 'mdo-baseline.json' } catch { Add-GapsioWarning "Custom Office policy baseline could not be read: $($_.Exception.Message)" }
    if ($custom) { $custom | Add-Member -NotePropertyName source -NotePropertyValue 'custom' -Force; return $custom }
    $appRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
    $b = Get-Content -Raw -Path (Join-Path $appRoot 'config/mdo-baseline.json') -ErrorAction Stop | ConvertFrom-Json -Depth 32
    $b | Add-Member -NotePropertyName source -NotePropertyValue 'default' -Force
    $b
}

function ConvertTo-GapsioMdoDisplay {
    # Policy value as text: booleans true/false, lists joined, empty lists '–' (none)
    [CmdletBinding()]
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [bool]) { return $(if ($Value) { 'true' } else { 'false' }) }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [System.Collections.IEnumerable]) { $l = @($Value | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { [string]$_ }); return $(if ($l.Count) { $l -join '; ' } else { 'none' }) }
    [string]$Value
}

function Test-GapsioMdoLevel {
    <#
    .SYNOPSIS
    Does a policy value meet one level (the Standard or the Strict value) of a baseline setting?
    Ops: eq (case-insensitive), lte / gte (numbers; min = values below are service defaults), order (an action at
    least as strong as the level, by the order list), empty (no entries). $null = cannot be judged (unexpected type).
    #>
    [CmdletBinding()]
    param($Value, $Setting, $Level)
    $op = [string](Get-GapsioProp $Setting 'op')
    switch ($op) {
        'empty' { return ($null -eq $Value -or ($Value -is [string] -and -not $Value.Trim()) -or ($Value -isnot [string] -and $Value -is [System.Collections.IEnumerable] -and -not @($Value | Where-Object { $null -ne $_ -and "$_" -ne '' }).Count)) }
        { $_ -in 'lte', 'gte' } {
            $n = 0.0
            if ($Value -is [bool] -or -not [double]::TryParse([string]$Value, [System.Globalization.NumberStyles]::Float, [cultureinfo]::InvariantCulture, [ref]$n)) { return $null }
            $min = Get-GapsioProp $Setting 'min'
            if ($null -ne $min -and $n -lt [double]$min) { return $false }
            if ($op -eq 'lte') { return ($n -le [double]$Level) } else { return ($n -ge [double]$Level) }
        }
        'order' {
            if ($Value -isnot [string]) { return $null }
            $order = @(Get-GapsioProp $Setting 'order' | ForEach-Object { ([string]$_).ToLowerInvariant() })
            $i = [array]::IndexOf($order, $Value.ToLowerInvariant()); $j = [array]::IndexOf($order, ([string]$Level).ToLowerInvariant())
            return ($i -ge 0 -and $j -ge 0 -and $i -ge $j)
        }
        default {
            if ($Level -is [bool]) {
                if ($Value -is [bool]) { return ($Value -eq $Level) }
                if ([string]$Value -in 'true', 'false', 'True', 'False') { return ([string]$Value -eq [string]$Level) }
                return $null
            }
            if ($Level -is [string] -and $Value -isnot [string]) { return $null }
            return ([string]$Value -eq [string]$Level)
        }
    }
}

function Get-GapsioMdoSettingResult {
    # strict / standard / below, unknown when the property is missing or has an unexpected type, na when the setting
    # needs Defender for Office 365 and the tenant has none
    [CmdletBinding()]
    param($Policy, $Setting, [bool]$MdoAvailable = $true)
    if ((Get-GapsioProp $Setting 'mdo') -and -not $MdoAvailable) { return 'na' }
    $prop = [string](Get-GapsioProp $Setting 'property')
    $exists = if ($Policy -is [System.Collections.IDictionary]) { $Policy.Contains($prop) } else { [bool]$Policy.PSObject.Properties[$prop] }
    if (-not $exists) { return 'unknown' }
    $v = Get-GapsioProp $Policy $prop
    $st = Test-GapsioMdoLevel -Value $v -Setting $Setting -Level (Get-GapsioProp $Setting 'strict')
    if ($null -eq $st) { return 'unknown' }
    if ($st) { return 'strict' }
    if (Test-GapsioMdoLevel -Value $v -Setting $Setting -Level (Get-GapsioProp $Setting 'standard')) { return 'standard' }
    'below'
}

function Get-GapsioMdoText { param($Value, [string]$Lang = 'en') $t = ConvertTo-GapsioText $Value; if ($t) { [string]$t[$Lang] } else { '' } }

function Get-GapsioMdoRecipients {
    # Recipient conditions of a rule (users, groups, domains) as plain lists
    param($Rule)
    [ordered]@{
        users   = @(Get-GapsioProp $Rule 'SentTo' | Where-Object { $_ } | ForEach-Object { [string]$_ })
        groups  = @(Get-GapsioProp $Rule 'SentToMemberOf' | Where-Object { $_ } | ForEach-Object { [string]$_ })
        domains = @(Get-GapsioProp $Rule 'RecipientDomainIs' | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        except  = (@(Get-GapsioProp $Rule 'ExceptIfSentTo') + @(Get-GapsioProp $Rule 'ExceptIfSentToMemberOf') + @(Get-GapsioProp $Rule 'ExceptIfRecipientDomainIs') | Where-Object { $_ }).Count -gt 0
    }
}

function Get-GapsioMdoPolicyName { param($Policy) $n = [string](Get-GapsioProp $Policy 'Name'); if (-not $n) { $n = [string](Get-GapsioProp $Policy 'Identity') }; $n }

function Update-GapsioOfficeMailPolicies {
    <#
    .SYNOPSIS
    Reads the EOP/MDO policies through the Exchange Online admin API and compares them with the baseline.
    Returns @{ row; policies; summary; findings }; never throws for API failures (state 'unavailable' + warning).
    #>
    [CmdletBinding()]
    param()
    $Tx = { param($en, $de) New-GapsioText -En $en -De $de }
    $Qd = { param($s) '„' + $s + '“' }   # German quotation marks around names
    $bl = Get-GapsioMdoBaseline
    $learn = [string](Get-GapsioProp (Get-GapsioProp $bl 'meta') 'url')
    $types = @(Get-GapsioProp $bl 'policyTypes')
    $settings = @(Get-GapsioProp $bl 'settings')
    $sevRank = @{ Critical = 4; High = 3; Medium = 2; Low = 1 }

    # Cmdlets to run: policy and rule cmdlets of the baseline types, presets, and the special checks
    $cmdlets = [System.Collections.Generic.List[string]]::new()
    foreach ($c in @('Get-OrganizationConfig', 'Get-AcceptedDomain')) { $cmdlets.Add($c) }
    foreach ($t in $types) { foreach ($n in 'policyCmdlet', 'ruleCmdlet', 'presetCmdlet') { $c = [string](Get-GapsioProp $t $n); if ($c -and -not $cmdlets.Contains($c)) { $cmdlets.Add($c) } } }
    foreach ($c in @('Get-TransportRule', 'Get-DkimSigningConfig', 'Get-ExternalInOutlook', 'Get-ReportSubmissionPolicy')) { if (-not $cmdlets.Contains($c)) { $cmdlets.Add($c) } }

    $data = @{}
    $cmdStatus = [System.Collections.Generic.List[object]]::new()
    $fatal = $null
    foreach ($c in $cmdlets) {
        if ($fatal) { $cmdStatus.Add([ordered]@{ cmdlet = $c; status = 'unavailable'; error = $fatal }); continue }
        try {
            $data[$c] = @(Invoke-GapsioExoCommand -Cmdlet $c)
            $cmdStatus.Add([ordered]@{ cmdlet = $c; status = 'ok'; error = $null; count = @($data[$c]).Count })
        }
        catch {
            $f = Get-GapsioExoFailure -Exception $_.Exception -Cmdlet $c
            $cmdStatus.Add([ordered]@{ cmdlet = $c; status = 'unavailable'; error = $f.reason })
            if ($f.fatal) { $fatal = $f.reason }
        }
    }
    $ok = { param($c) $data.ContainsKey($c) }
    $eopTypes = @($types | Where-Object { -not (Get-GapsioProp $_ 'mdo') -and -not (Get-GapsioProp $_ 'global') })
    $coreOk = @($eopTypes | Where-Object { & $ok ([string]$_.policyCmdlet) }).Count
    $summary = [ordered]@{
        state = 'ok'; reason = $null; checkedAt = [DateTime]::UtcNow.ToString('o')
        baselineVersion = [string](Get-GapsioProp $bl 'version'); baselineSource = [string](Get-GapsioProp $bl 'source'); learnUrl = $learn
        sourceUpdated = [string](Get-GapsioProp (Get-GapsioProp $bl 'meta') 'sourceUpdated')
        cmdlets = @($cmdStatus)
    }
    $title = 'Policy baseline (Exchange Online admin API)'
    if (-not $coreOk) {
        $reason = if ($fatal) { $fatal } else { @($cmdStatus | Where-Object { $_.status -ne 'ok' } | Select-Object -First 1).error }
        if (-not $reason) { $reason = 'No policy could be read.' }
        Add-GapsioWarning "Office policy baseline unavailable: $reason"
        $summary.state = 'unavailable'; $summary.reason = $reason
        return [ordered]@{ row = [ordered]@{ key = 'mail_policies'; title = $title; workload = 'Policy baseline'; status = 'unavailable'; error = $reason; result = @() }; policies = @(); summary = $summary; findings = @() }
    }
    $missing = @($cmdStatus | Where-Object { $_.status -ne 'ok' -and $_.error -notmatch 'not available in this tenant' })
    if ($missing.Count) {
        $summary.state = 'partial'; $summary.reason = "$($missing.Count) of $($cmdStatus.Count) Exchange Online cmdlet(s) could not be read."
        Add-GapsioWarning "Office policy baseline: $($missing.Count) cmdlet(s) could not be read – $(@($missing | ForEach-Object { $_.cmdlet }) -join ', '). First error: $($missing[0].error)"
    }

    $mdo = & $ok 'Get-SafeLinksPolicy'
    $accepted = @(if (& $ok 'Get-AcceptedDomain') { $data['Get-AcceptedDomain'] | ForEach-Object { [ordered]@{ name = ([string](Get-GapsioProp $_ 'DomainName')).ToLowerInvariant(); type = [string](Get-GapsioProp $_ 'DomainType') } } | Where-Object { $_.name } })
    $acceptedNames = @($accepted | ForEach-Object { $_.name })

    # Preset security policies: the EOP and ATP protection policy rules name the policies they manage
    $presetOf = @{}   # policy name (lower) -> Standard / Strict
    $presets = [ordered]@{}
    foreach ($pc in 'Get-EOPProtectionPolicyRule', 'Get-ATPProtectionPolicyRule') {
        if (-not (& $ok $pc)) { continue }
        foreach ($r in $data[$pc]) {
            $rn = Get-GapsioMdoPolicyName $r
            $kind = if ($rn -match 'Strict') { 'Strict' } elseif ($rn -match 'Standard') { 'Standard' } else { $null }
            if (-not $kind) { continue }
            $presets["$(if ($pc -match 'ATP') { 'atp' } else { 'eop' })$kind"] = [ordered]@{ state = [string](Get-GapsioProp $r 'State'); recipients = Get-GapsioMdoRecipients $r }
            foreach ($ref in 'MalwareFilterPolicy', 'HostedContentFilterPolicy', 'AntiPhishPolicy', 'SafeLinksPolicy', 'SafeAttachmentPolicy') {
                $pn = [string](Get-GapsioProp $r $ref); if ($pn) { $presetOf[$pn.ToLowerInvariant()] = $kind }
            }
        }
    }

    $rows = [System.Collections.Generic.List[object]]::new()
    $policies = [System.Collections.Generic.List[object]]::new()
    $findings = [System.Collections.Generic.List[object]]::new()
    $counts = [ordered]@{ policies = 0; evaluated = 0; settings = 0; strict = 0; standard = 0; below = 0; unknown = 0; na = 0 }
    $appliedRules = @{}   # policy type -> enabled rules (custom and preset) for coverage

    foreach ($t in $types) {
        $tid = [string]$t.id
        $pcmd = [string]$t.policyCmdlet
        if (-not (& $ok $pcmd)) { continue }
        $tName = ConvertTo-GapsioText (Get-GapsioProp $t 'name')
        $isGlobal = [bool](Get-GapsioProp $t 'global')
        $rules = if ((Get-GapsioProp $t 'ruleCmdlet') -and (& $ok ([string]$t.ruleCmdlet))) { @($data[[string]$t.ruleCmdlet]) } else { $null }
        $appliedRules[$tid] = [System.Collections.Generic.List[object]]::new()
        $presetRef = [string](Get-GapsioProp $t 'presetRef')
        if ($presetRef -and (Get-GapsioProp $t 'presetCmdlet') -and (& $ok ([string]$t.presetCmdlet))) {
            foreach ($r in $data[[string]$t.presetCmdlet]) { if ([string](Get-GapsioProp $r 'State') -eq 'Enabled' -and (Get-GapsioProp $r $presetRef)) { $appliedRules[$tid].Add([ordered]@{ preset = $true; recipients = Get-GapsioMdoRecipients $r }) } }
        }
        foreach ($p in @($data[$pcmd])) {
            $name = if ($isGlobal) { 'Default' } else { Get-GapsioMdoPolicyName $p }
            if (-not $name) { continue }
            $counts.policies++
            $isDefault = $isGlobal -or [bool](Get-GapsioProp $p 'IsDefault')
            $rec = [string](Get-GapsioProp $p 'RecommendedPolicyType')
            $preset = if ($rec -in 'Standard', 'Strict') { $rec } elseif ($presetOf.ContainsKey($name.ToLowerInvariant())) { $presetOf[$name.ToLowerInvariant()] }
            elseif ([bool](Get-GapsioProp $p 'IsBuiltInProtection') -or $rec -eq 'BuiltInProtection' -or $name -match '^Built-In Protection Policy') { 'BuiltIn' } else { $null }
            $rule = $null; $ruleState = if ($isDefault) { 'default' } else { 'none' }; $nobody = $false; $priority = $null
            if (-not $isDefault -and -not $preset -and $null -ne $rules) {
                $rule = @($rules | Where-Object { [string](Get-GapsioProp $_ ([string]$t.ruleRef)) -eq $name }) | Select-Object -First 1
                if ($rule) {
                    $ruleState = [string](Get-GapsioProp $rule 'State'); if (-not $ruleState) { $ruleState = 'Enabled' }
                    $priority = Get-GapsioProp $rule 'Priority'
                    $rc = Get-GapsioMdoRecipients $rule
                    # Only domains that are not accepted domains and no users or groups: the rule matches no recipient
                    if (-not $rc.users.Count -and -not $rc.groups.Count -and $rc.domains.Count -and $acceptedNames.Count -and -not @($rc.domains | Where-Object { $_ -in $acceptedNames }).Count) { $nobody = $true }
                    if ($ruleState -eq 'Enabled' -and -not $nobody) { $appliedRules[$tid].Add([ordered]@{ preset = $false; recipients = $rc }) }
                }
                else { $nobody = $true }
            }
            if ($preset -and $preset -ne 'BuiltIn') {
                $pr = $presets["$(if (Get-GapsioProp $t 'mdo') { 'atp' } else { 'eop' })$preset"]
                $ruleState = if ($pr) { $pr.state } else { 'none' }
            }
            if ($preset -eq 'BuiltIn') { $ruleState = 'builtin' }
            $applied = $isDefault -or $preset -eq 'BuiltIn' -or ($ruleState -eq 'Enabled' -and -not $nobody)
            $pol = [ordered]@{ policyType = $tid; policy = $name; isDefault = $isDefault; preset = $preset; ruleState = $ruleState; priority = $priority; applied = $applied; coversNobody = $nobody; strict = 0; standard = 0; below = 0; unknown = 0 }
            $policies.Add($pol)
            $pkey = "$tid|$name"

            # Custom policy that protects nobody: switched-off rule, no rule, or a rule for recipients that do not exist
            if (-not $isDefault -and -not $preset -and $null -ne $rules) {
                $mdoType = [bool](Get-GapsioProp $t 'mdo')
                if ($nobody) {
                    $findings.Add([ordered]@{ id = "mdo.nobody|$pkey"; severity = $(if ($mdoType) { 'Medium' } else { 'Low' })
                            title = & $Tx "$($tName.en) policy '$name' covers no one" "$($tName.de)-Richtlinie $(& $Qd $name) gilt für niemanden"
                            detail = & $Tx "The policy has $(if ($rule) { 'a rule whose recipient domains are not accepted domains of the organisation' } else { 'no rule' }), so it applies to no recipient. Settings in it give a false sense of protection." "Die Richtlinie hat $(if ($rule) { 'eine Regel, deren Empfängerdomänen keine akzeptierten Domänen der Organisation sind' } else { 'keine Regel' }) und gilt daher für keinen Empfänger. Ihre Einstellungen täuschen Schutz nur vor."
                            recommendation = & $Tx 'Assign the policy to users, groups or accepted domains – or delete it. Check who is protected by the Standard/Strict preset or Built-in protection instead.' 'Die Richtlinie Benutzern, Gruppen oder akzeptierten Domänen zuweisen – oder löschen. Prüfen, wer stattdessen durch die Standard-/Strict-Voreinstellung oder den integrierten Schutz geschützt ist.' })
                }
                elseif ($ruleState -ne 'Enabled') {
                    $findings.Add([ordered]@{ id = "mdo.ruledisabled|$pkey"; severity = $(if ($mdoType) { 'Medium' } else { 'Low' })
                            title = & $Tx "$($tName.en) policy '$name' is switched off" "$($tName.de)-Richtlinie $(& $Qd $name) ist ausgeschaltet"
                            detail = & $Tx "The rule of the custom policy is $ruleState. Its recipients fall back to the next policy by priority or to the default/Built-in protection." "Die Regel der benutzerdefinierten Richtlinie ist $ruleState. Ihre Empfänger fallen auf die nächste Richtlinie nach Priorität oder den Standard-/integrierten Schutz zurück."
                            recommendation = & $Tx 'Turn the rule on again if the policy is still wanted, otherwise delete it so the configuration stays readable.' 'Die Regel wieder einschalten, wenn die Richtlinie noch gebraucht wird, sonst löschen, damit die Konfiguration nachvollziehbar bleibt.' })
                }
            }
            if ($preset -or -not $applied) { continue }

            # Compare every baseline setting of this type
            $counts.evaluated++
            $below = [System.Collections.Generic.List[object]]::new()
            foreach ($s in @($settings | Where-Object { [string]$_.policyType -eq $tid })) {
                $res = Get-GapsioMdoSettingResult -Policy $p -Setting $s -MdoAvailable $mdo
                $prop = [string]$s.property
                $cur = ConvertTo-GapsioMdoDisplay (Get-GapsioProp $p $prop)
                $counts.settings++; $counts[$res]++
                if ($pol.Contains($res)) { $pol[$res]++ }
                $std = ConvertTo-GapsioMdoDisplay (Get-GapsioProp $s 'standard'); $str = ConvertTo-GapsioMdoDisplay (Get-GapsioProp $s 'strict')
                $rows.Add([ordered]@{
                        key = "$pkey|$($s.id)"; fp = Get-GapsioHash "$cur|$res"; label = "$($tName.en) '$name' – $prop"; state = "$cur ($res)"
                        policyType = $tid; policy = $name; isDefault = $isDefault; ruleState = $ruleState; settingId = [string]$s.id; property = $prop
                        current = $cur; standard = $std; strict = $str; result = $res; severity = [string]$s.severity
                    })
                if ($res -eq 'below') {
                    # Automatic forwarding switched on is a finding of its own (High), not part of the aggregate
                    if ($prop -eq 'AutoForwardingMode' -and [string](Get-GapsioProp $p $prop) -eq 'On') {
                        $findings.Add([ordered]@{ id = "mdo.autoforward|$pkey"; severity = 'High'
                                title = & $Tx "Automatic external forwarding is allowed (outbound policy '$name')" "Automatische externe Weiterleitung ist erlaubt (Ausgangsrichtlinie $(& $Qd $name))"
                                detail = & $Tx "AutoForwardingMode is On: every covered mailbox can forward mail to external addresses with inbox rules or forwarding settings. Attackers use this to keep receiving mail after an account takeover." "AutoForwardingMode ist On: Jedes erfasste Postfach kann E-Mails per Posteingangsregel oder Weiterleitung an externe Adressen senden. Angreifer nutzen das, um nach einer Kontoübernahme weiter E-Mails zu erhalten."
                                recommendation = & $Tx 'Set-HostedOutboundSpamFilterPolicy -AutoForwardingMode Off; allow forwarding only for named mailboxes in a separate custom outbound policy.' 'Set-HostedOutboundSpamFilterPolicy -AutoForwardingMode Off; Weiterleitung nur für benannte Postfächer in einer eigenen Ausgangsrichtlinie zulassen.' })
                        continue
                    }
                    $below.Add([ordered]@{ s = $s; cur = $cur; std = $std; str = $str })
                }
            }
            if ($below.Count) {
                $top = @($below | Sort-Object { - $sevRank[[string]$_.s.severity] }, { [string]$_.s.id })
                $sev = [string]$top[0].s.severity
                $lines = { param($lang) @($top | ForEach-Object { "$(Get-GapsioMdoText $_.s.title $lang) ($($_.s.property)): $(if ($null -ne $_.cur) { $_.cur } else { '–' }) – Standard $($_.std), Strict $($_.str)" }) -join '; ' }
                $fixes = { param($lang) @($top | Select-Object -First 5 | ForEach-Object { Get-GapsioMdoText $_.s.fix $lang }) -join ' · ' }
                $findings.Add([ordered]@{ id = "mdo.baseline|$pkey"; severity = $sev
                        title = & $Tx "$($tName.en) policy '$name' is below the Microsoft Standard recommendation in $($below.Count) setting(s)" "$($tName.de)-Richtlinie $(& $Qd $name) liegt in $($below.Count) Einstellung(en) unter der Microsoft-Standard-Empfehlung"
                        detail = & $Tx "$(& $lines 'en'). Source: $learn" "$(& $lines 'de'). Quelle: $learn"
                        recommendation = & $Tx "$(& $fixes 'en'). Alternatively assign the users to the Standard or Strict preset security policy, which Microsoft keeps up to date." "$(& $fixes 'de'). Alternativ die Benutzer der voreingestellten Sicherheitsrichtlinie Standard oder Strict zuweisen, die Microsoft aktuell hält." })
            }
        }
    }

    # Mail flow rules that bypass spam filtering or Defender scanning
    $bypass = 0
    if (& $ok 'Get-TransportRule') {
        foreach ($r in $data['Get-TransportRule']) {
            if ([string](Get-GapsioProp $r 'State') -eq 'Disabled') { continue }
            $mode = [string](Get-GapsioProp $r 'Mode'); if ($mode -and $mode -ne 'Enforce') { continue }
            $why = [System.Collections.Generic.List[string]]::new()
            if ([string](Get-GapsioProp $r 'SetSCL') -eq '-1') { $why.Add('SetSCL -1 (bypass spam filtering)') }
            $hn = [string](Get-GapsioProp $r 'SetHeaderName')
            if ($hn -match 'SkipSafeLinksProcessing') { $why.Add("$hn (skip Safe Links)") }
            if ($hn -match 'SkipSafeAttachmentProcessing') { $why.Add("$hn (skip Safe Attachments)") }
            if ($hn -match 'X-Forefront-Antispam-Report|X-MS-Exchange-Organization-SCL') { $why.Add("$hn (sets the spam verdict)") }
            if (-not $why.Count) { continue }
            $bypass++
            $rn = Get-GapsioMdoPolicyName $r
            $cond = @(foreach ($cp in 'From', 'SenderDomainIs', 'SenderIpRanges', 'FromAddressContainsWords', 'HeaderContainsMessageHeader') { $cv = Get-GapsioProp $r $cp; if ($cv) { "$cp=$(ConvertTo-GapsioMdoDisplay $cv)" } }) -join ', '
            $findings.Add([ordered]@{ id = "mdo.transport|$rn"; severity = 'High'
                    title = & $Tx "Mail flow rule '$rn' bypasses mail protection" "Nachrichtenflussregel $(& $Qd $rn) umgeht den E-Mail-Schutz"
                    detail = & $Tx "$($why -join '; ')$(if ($cond) { ". Conditions: $cond" } else { '. The rule has no sender condition.' }). Messages that match are delivered without spam/phish filtering or Defender scanning – a spoofed sender that matches gets straight to the inbox." "$($why -join '; ')$(if ($cond) { ". Bedingungen: $cond" } else { '. Die Regel hat keine Absenderbedingung.' }). Passende Nachrichten werden ohne Spam-/Phishing-Filter oder Defender-Prüfung zugestellt – ein gefälschter Absender, der passt, landet direkt im Posteingang."
                    recommendation = & $Tx 'Remove the bypass. For phishing simulations and SecOps mailboxes use the advanced delivery policy; for false positives use the Tenant Allow/Block List.' 'Die Umgehung entfernen. Für Phishing-Simulationen und SecOps-Postfächer die erweiterte Zustellungsrichtlinie verwenden, für Fehlalarme die Mandanten-Zulassungs-/Sperrliste.' })
        }
    }

    # DKIM: accepted domains (except *.onmicrosoft.com) without enabled DKIM signing
    $dkimOff = @()
    if ((& $ok 'Get-DkimSigningConfig') -and $accepted.Count) {
        $dk = @{}; foreach ($d in $data['Get-DkimSigningConfig']) { $dn = ([string](Get-GapsioProp $d 'Domain')).ToLowerInvariant(); if ($dn) { $dk[$dn] = [bool](Get-GapsioProp $d 'Enabled') } }
        $dkimOff = @($accepted | Where-Object { $_.name -notmatch '\.onmicrosoft\.(com|de|us)$|\.partner\.onmschina\.cn$' -and $_.type -ne 'ExternalRelay' -and -not $dk[$_.name] } | ForEach-Object { $_.name } | Sort-Object)
        if ($dkimOff.Count) {
            $findings.Add([ordered]@{ id = 'mdo.dkim'; severity = 'Medium'
                    title = & $Tx "DKIM signing is off for $($dkimOff.Count) accepted domain(s)" "DKIM-Signatur ist für $($dkimOff.Count) akzeptierte Domäne(n) ausgeschaltet"
                    detail = & $Tx "$($dkimOff -join ', '). Without DKIM, DMARC for these domains depends on SPF alone and breaks on forwarding; receivers can trust mail from them less. Domains that never send mail can be ignored – publish a reject DMARC record for them." "$($dkimOff -join ', '). Ohne DKIM hängt DMARC dieser Domänen allein an SPF und scheitert bei Weiterleitungen; Empfänger vertrauen ihren E-Mails weniger. Domänen, die nie E-Mails senden, können ignoriert werden – für sie einen DMARC-Eintrag mit reject veröffentlichen."
                    recommendation = & $Tx 'Defender portal > Email authentication settings > DKIM: publish the two CNAME records and enable signing for each sending domain.' 'Defender-Portal > E-Mail-Authentifizierungseinstellungen > DKIM: die beiden CNAME-Einträge veröffentlichen und die Signatur für jede sendende Domäne einschalten.' })
        }
    }

    # Mailbox auditing switched off for the organisation
    $auditDisabled = $null
    if (& $ok 'Get-OrganizationConfig') {
        $auditDisabled = [bool](Get-GapsioProp @($data['Get-OrganizationConfig'])[0] 'AuditDisabled')
        if ($auditDisabled) {
            $findings.Add([ordered]@{ id = 'mdo.auditdisabled'; severity = 'High'
                    title = & $Tx 'Mailbox auditing is switched off for the organisation' 'Postfachüberwachung ist für die Organisation ausgeschaltet'
                    detail = & $Tx 'Get-OrganizationConfig reports AuditDisabled = True. No mailbox audit events (MailItemsAccessed, Send, inbox rule changes) are recorded – an account takeover cannot be investigated.' 'Get-OrganizationConfig meldet AuditDisabled = True. Es werden keine Postfach-Überwachungsereignisse (MailItemsAccessed, Send, Änderungen an Posteingangsregeln) aufgezeichnet – eine Kontoübernahme lässt sich nicht untersuchen.'
                    recommendation = & $Tx 'Set-OrganizationConfig -AuditDisabled $false' 'Set-OrganizationConfig -AuditDisabled $false' })
        }
    }

    # External sender tagging in Outlook
    $externalTag = $null
    if (& $ok 'Get-ExternalInOutlook') {
        $externalTag = [bool](Get-GapsioProp @($data['Get-ExternalInOutlook'])[0] 'Enabled')
        if (-not $externalTag) {
            $findings.Add([ordered]@{ id = 'mdo.externaltag'; severity = 'Low'
                    title = & $Tx 'Outlook does not tag messages from external senders' 'Outlook kennzeichnet E-Mails externer Absender nicht'
                    detail = & $Tx 'Get-ExternalInOutlook reports Enabled = False. Users get no "External" tag on messages from outside the organisation, which makes impersonation of colleagues harder to notice.' 'Get-ExternalInOutlook meldet Enabled = False. Benutzer sehen kein „Extern“-Kennzeichen an E-Mails von außerhalb der Organisation; der Identitätswechsel von Kollegen fällt schwerer auf.'
                    recommendation = & $Tx 'Set-ExternalInOutlook -Enabled $true' 'Set-ExternalInOutlook -Enabled $true' })
        }
    }
    $reportToMs = $null
    if (& $ok 'Get-ReportSubmissionPolicy') { $rs = @($data['Get-ReportSubmissionPolicy'])[0]; if ($rs) { $reportToMs = Get-GapsioProp $rs 'EnableReportToMicrosoft' } }

    # Coverage: who is protected by Safe Links / Safe Attachments beyond Built-in protection (where determinable)
    $coverage = [ordered]@{}
    if ($mdo) {
        foreach ($tid in 'SafeLinks', 'SafeAttachments') {
            if (-not $appliedRules.Contains($tid)) { continue }
            $list = @($appliedRules[$tid])
            $tName = ConvertTo-GapsioText (Get-GapsioProp ($types | Where-Object { $_.id -eq $tid } | Select-Object -First 1) 'name')
            if (-not $list.Count) {
                $coverage[$tid] = 'builtInOnly'
                $findings.Add([ordered]@{ id = "mdo.coverage|$tid"; severity = 'Medium'
                        title = & $Tx "$($tName.en): only Built-in protection applies" "$($tName.de): nur der integrierte Schutz greift"
                        detail = & $Tx "No Standard or Strict preset security policy and no enabled custom $($tName.en) policy covers any recipient. Built-in protection is a minimum: for Safe Links it allows click-through and does not scan internal mail." "Weder eine voreingestellte Sicherheitsrichtlinie Standard/Strict noch eine aktive benutzerdefinierte $($tName.de)-Richtlinie erfasst Empfänger. Der integrierte Schutz ist nur ein Minimum: Bei Safe Links erlaubt er das Durchklicken und prüft keine internen E-Mails."
                        recommendation = & $Tx 'Assign all users to the Standard (or Strict) preset security policy in the Defender portal, or create a custom policy for all accepted domains.' 'Alle Benutzer im Defender-Portal der voreingestellten Sicherheitsrichtlinie Standard (oder Strict) zuweisen oder eine benutzerdefinierte Richtlinie für alle akzeptierten Domänen anlegen.' })
                continue
            }
            # Determinable only when every applied rule targets domains (no users, groups or exceptions)
            $all = @($list | Where-Object { -not $_.recipients.users.Count -and -not $_.recipients.groups.Count -and -not $_.recipients.domains.Count })
            $domainOnly = @($list | Where-Object { $_.recipients.domains.Count -and -not $_.recipients.users.Count -and -not $_.recipients.groups.Count -and -not $_.recipients.except }).Count -eq $list.Count
            if ($all.Count) { $coverage[$tid] = 'all'; continue }
            if (-not $domainOnly -or -not $accepted.Count) { $coverage[$tid] = 'partialUnknown'; continue }
            $covered = @($list | ForEach-Object { $_.recipients.domains })
            $gap = @($accepted | Where-Object { $_.name -notmatch '\.onmicrosoft\.' -and $_.name -notin $covered } | ForEach-Object { $_.name } | Sort-Object)
            $coverage[$tid] = if ($gap.Count) { 'domainsMissing' } else { 'all' }
            if ($gap.Count) {
                $findings.Add([ordered]@{ id = "mdo.coverage.domains|$tid"; severity = 'Medium'
                        title = & $Tx "$($tName.en): $($gap.Count) accepted domain(s) are only covered by Built-in protection" "$($tName.de): $($gap.Count) akzeptierte Domäne(n) nur durch den integrierten Schutz abgedeckt"
                        detail = & $Tx "Recipients in $($gap -join ', ') are in no preset or custom $($tName.en) policy." "Empfänger in $($gap -join ', ') sind in keiner voreingestellten oder benutzerdefinierten $($tName.de)-Richtlinie."
                        recommendation = & $Tx 'Add the domains to the Standard/Strict preset or to a custom policy.' 'Die Domänen zur Standard-/Strict-Voreinstellung oder zu einer benutzerdefinierten Richtlinie hinzufügen.' })
            }
        }
    }

    # Settings catalogue for the portal (titles, properties, fixes) – static baseline data, no tenant data
    $catalog = [ordered]@{}
    foreach ($s in $settings) { $catalog[[string]$s.id] = [ordered]@{ policyType = [string]$s.policyType; property = [string]$s.property; severity = [string]$s.severity; title = ConvertTo-GapsioText $s.title; rationale = ConvertTo-GapsioText $s.rationale; fix = ConvertTo-GapsioText $s.fix } }
    $typeNames = [ordered]@{}; foreach ($t in $types) { $typeNames[[string]$t.id] = ConvertTo-GapsioText (Get-GapsioProp $t 'name') }

    $summary['mdo'] = $mdo
    $summary['counts'] = $counts
    $summary['presets'] = $presets
    $summary['policies'] = @($policies)
    $summary['coverage'] = $coverage
    $summary['transportBypass'] = $(if (& $ok 'Get-TransportRule') { $bypass } else { $null })
    $summary['dkimDisabled'] = $(if (& $ok 'Get-DkimSigningConfig') { $dkimOff.Count } else { $null })
    $summary['auditDisabled'] = $auditDisabled
    $summary['externalTagging'] = $externalTag
    $summary['reportToMicrosoft'] = $reportToMs
    $summary['settings'] = $catalog
    $summary['types'] = $typeNames
    $row = [ordered]@{ key = 'mail_policies'; title = $title; workload = 'Policy baseline'; status = 'ok'; error = $summary.reason
        result = @([ordered]@{ policies = $counts.policies; evaluated = $counts.evaluated; below = $counts.below; standard = $counts.standard; strict = $counts.strict; findings = $findings.Count }) }
    [ordered]@{ row = $row; policies = @($rows); summary = $summary; findings = @($findings) }
}
