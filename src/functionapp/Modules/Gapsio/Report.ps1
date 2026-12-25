# Weekly report: a scheduled management summary sent to a webhook (Teams workflow, Power Automate or any HTTPS
# endpoint accepting JSON). Built from the state blobs only – no Microsoft API call, no secrets in the payload.

$script:GapsioReportDefaultSchedule = '0 30 6 * * 1'
$script:GapsioReportMinHours = 20         # a scheduled report is not sent twice within this many hours
$script:GapsioReportMaxBytes = 27000      # Teams rejects cards above ~28 KB
$script:GapsioReportStaleHours = 48
$script:GapsioReportExpiringDays = 14
$script:GapsioReportModuleNames = @{
    endpoint = @('Endpoint', 'Endpoint'); agents = @('AI agents', 'KI-Agents'); access = @('Access', 'Berechtigungen'); licensing = @('Licensing', 'Lizenzierung')
    officepreview = @('Office 365', 'Office 365'); purviewpreview = @('Purview DLP', 'Purview DLP'); digest = @('Change digest', 'Änderungs-Digest')
}
$script:GapsioReportTexts = @{
    'title'            = @('Gapsio weekly report', 'Gapsio-Wochenbericht')
    'period'           = @('{0} to {1}', '{0} bis {1}')
    'open'             = @('Open findings (not accepted)', 'Offene Befunde (nicht akzeptiert)')
    'sev.Critical'     = @('Critical', 'Kritisch')
    'sev.High'         = @('High', 'Hoch')
    'sev.Medium'       = @('Medium', 'Mittel')
    'sev.Low'          = @('Low', 'Niedrig')
    'delta'            = @('Small numbers: change against {0} days ago', 'Kleine Zahlen: Veränderung gegenüber vor {0} Tagen')
    'delta.none'       = @('no comparison yet', 'noch kein Vergleich')
    'fact.new'         = @('New findings ({0} days)', 'Neue Befunde ({0} Tage)')
    'fact.resolved'    = @('Resolved findings ({0} days)', 'Behobene Befunde ({0} Tage)')
    'fact.unassigned'  = @('Open High/Critical without assignee', 'Offen Hoch/Kritisch ohne Zuständige')
    'fact.warnings'    = @('Notices in the last runs', 'Hinweise der letzten Läufe')
    'fact.license'     = @('Licence', 'Lizenz')
    'fact.version'     = @('Version', 'Version')
    'modules'          = @('Modules', 'Module')
    'col.module'       = @('Module', 'Modul')
    'col.open'         = @('Open C/H/M/L', 'Offen K/H/M/N')
    'col.delta'        = @('Change', 'Veränderung')
    'col.newres'       = @('New/resolved', 'Neu/behoben')
    'col.lastrun'      = @('Last run', 'Letzter Lauf')
    'never'            = @('never', 'nie')
    'attention'        = @('Needs attention', 'Handlungsbedarf')
    'att.none'         = @('Nothing needs attention: all modules ran on schedule.', 'Kein Handlungsbedarf: Alle Module sind planmäßig gelaufen.')
    'att.stale'        = @('Not run for more than {0} hours: {1}. Check the Function App and Application Insights.', 'Seit mehr als {0} Stunden nicht gelaufen: {1}. Function App und Application Insights prüfen.')
    'att.expired'      = @('{0} risk acceptance(s) expired and count as open again.', '{0} Risikoakzeptanz(en) abgelaufen; die Befunde zählen wieder als offen.')
    'att.expiring'     = @('{0} risk acceptance(s) expire within {1} days.', '{0} Risikoakzeptanz(en) laufen in den nächsten {1} Tagen ab.')
    'att.unassigned'   = @('{0} open High/Critical finding(s) have no assignee.', '{0} offene(r) Befund(e) Hoch/Kritisch ohne Zuständige.')
    'att.license'      = @('Licence: {0}.', 'Lizenz: {0}.')
    'att.update'       = @('Gapsio {0} is available (installed: {1}).', 'Gapsio {0} ist verfügbar (installiert: {1}).')
    'att.errors'       = @('Some data could not be read for this report: {0}', 'Einige Daten konnten für diesen Bericht nicht gelesen werden: {0}')
    'top'              = @('Top open High/Critical findings', 'Wichtigste offene Befunde (Hoch/Kritisch)')
    'top.none'         = @('No open High or Critical findings.', 'Keine offenen Befunde mit Schweregrad Hoch oder Kritisch.')
    'top.count'        = @('{0} open High/Critical finding(s).', '{0} offene(r) Befund(e) Hoch/Kritisch.')
    'assignee.none'    = @('unassigned', 'nicht zugewiesen')
    'acc.expiring'     = @('Risk acceptances expiring within {0} days', 'Risikoakzeptanzen, die in {0} Tagen ablaufen')
    'acc.expired'      = @('Expired risk acceptances', 'Abgelaufene Risikoakzeptanzen')
    'acc.item'         = @('{0} · {1} · owner {2} · expires {3}', '{0} · {1} · verantwortlich {2} · läuft ab {3}')
    'more'             = @('… and {0} more', '… und {0} weitere')
    'community'        = @('Community edition: this report contains counts only, no finding titles. With a Gapsio licence the findings and risk acceptances are listed by name.', 'Community-Edition: Dieser Bericht enthält nur Zahlen, keine Befundtitel. Mit einer Gapsio-Lizenz werden Befunde und Risikoakzeptanzen namentlich aufgeführt.')
    'open.portal'      = @('Open executive report', 'Management-Bericht öffnen')
    'lic.None'         = @('Community edition (no licence key)', 'Community-Edition (kein Lizenzschlüssel)')
    'lic.Valid'        = @('valid until {0}', 'gültig bis {0}')
    'lic.ValidOpen'    = @('valid', 'gültig')
    'lic.ExpiringSoon' = @('expires on {0} ({1} days left)', 'läuft am {0} ab (noch {1} Tage)')
    'lic.Expired'      = @('expired on {0}', 'abgelaufen am {0}')
    'lic.Invalid'      = @('licence key is not valid', 'Lizenzschlüssel ist ungültig')
    'lic.WrongTenant'  = @('licence key belongs to another tenant', 'Lizenzschlüssel gehört zu einem anderen Tenant')
    'ver.current'      = @('{0} (up to date)', '{0} (aktuell)')
    'ver.update'       = @('{0} – update to {1} available', '{0} – Update auf {1} verfügbar')
}

function Get-GapsioReportText {
    param([Parameter(Mandatory)][string]$Key, [string]$Lang = 'en', [object[]]$Arguments = @())
    $pair = $script:GapsioReportTexts[$Key]
    if (-not $pair) { return $Key }
    $s = if ($Lang -eq 'de') { $pair[1] } else { $pair[0] }
    if ($Arguments.Count) { $s -f $Arguments } else { $s }
}

function Format-GapsioReportDate {
    param($Value, [string]$Lang = 'en', [switch]$Time)
    if ($null -eq $Value -or "$Value" -eq '') { return (Get-GapsioReportText 'never' $Lang) }
    try { $d = ConvertTo-GapsioUtc $Value } catch { return [string]$Value }
    $fmt = if ($Lang -eq 'de') { 'dd.MM.yyyy' } else { 'yyyy-MM-dd' }
    if ($Time) { $fmt += ' HH:mm' }
    $d.ToString($fmt, [Globalization.CultureInfo]::InvariantCulture) + $(if ($Time) { ' UTC' } else { '' })
}

function Get-GapsioReportModuleName {
    param([string]$Module, [string]$Lang = 'en')
    $n = $script:GapsioReportModuleNames[$Module]
    if (-not $n) { return $Module }
    if ($Lang -eq 'de') { $n[1] } else { $n[0] }
}

function Get-GapsioReportWebhook {
    <#
    .SYNOPSIS
    The report webhook from GAPSIO_REPORT_WEBHOOK. 'notify' reuses GAPSIO_NOTIFY_WEBHOOK. Returns configured (a value
    is set), valid (an https URL), source ('report' or 'notify') and the URL – callers must never return the URL to the
    portal or a log: Teams and Power Automate URLs carry a signature.
    #>
    $raw = ([string](Get-GapsioSetting -Name 'GAPSIO_REPORT_WEBHOOK')).Trim()
    $r = [ordered]@{ configured = $false; valid = $false; source = $null; url = $null }
    if (-not $raw) { return $r }
    $r.configured = $true
    if ($raw -ieq 'notify') { $r.source = 'notify'; $raw = ([string](Get-GapsioSetting -Name 'GAPSIO_NOTIFY_WEBHOOK')).Trim() } else { $r.source = 'report' }
    if (-not $raw) { return $r }
    $r.url = $raw
    $r.valid = $raw -match '^https://[^\s/]+'
    $r
}

function Get-GapsioReportLanguage {
    param([string]$Lang)
    if (-not $Lang) { $Lang = Get-GapsioSetting -Name 'GAPSIO_REPORT_LANG' -Default 'en' }
    if ($Lang.Trim().ToLowerInvariant() -eq 'de') { 'de' } else { 'en' }
}

function New-GapsioReportCounts { [ordered]@{ Critical = 0; High = 0; Medium = 0; Low = 0 } }

function ConvertTo-GapsioReportCounts {
    param($Value)
    $c = New-GapsioReportCounts
    if ($null -eq $Value) { return $null }
    foreach ($k in @($c.Keys)) { $v = Get-GapsioProp $Value $k; if ($null -ne $v) { $c[$k] = [int]$v } }
    $c
}

function New-GapsioReport {
    <#
    .SYNOPSIS
    Builds the weekly report from state data (no storage or API access – everything is passed in, so it is testable).
    -Runs: run index (state/runs.json). -Latest: module -> latest snapshot. -Changes: module -> change history.
    In the Community tier the report contains counts only: no finding titles, no acceptance titles, no assignee names.
    #>
    param(
        [string[]]$Modules = @(),
        [object[]]$Runs = @(),
        [string]$Tenant,
        [hashtable]$Latest = @{},
        [hashtable]$Changes = @{},
        [object[]]$Acceptances = @(),
        [object[]]$Assignments = @(),
        $License,
        [ValidateSet('Full', 'Community')][string]$Tier = 'Full',
        $Release,
        [string]$CurrentVersion = (Get-GapsioVersion),
        [ValidateSet('en', 'de')][string]$Lang = 'en',
        [datetime]$Now = [DateTime]::UtcNow,
        [int]$PeriodDays = 7,
        [int]$StaleHours = $script:GapsioReportStaleHours,
        [int]$ExpiringDays = $script:GapsioReportExpiringDays,
        [string]$Portal,
        [string[]]$Errors = @()
    )
    $Now = $Now.ToUniversalTime()
    $from = $Now.AddDays(-$PeriodDays)
    $community = $Tier -eq 'Community'
    $pick = { param($o) if ($null -eq $o) { '' } elseif ($o -is [string]) { $o } else { $v = Get-GapsioProp $o $Lang; if (-not $v) { $v = Get-GapsioProp $o 'en' }; [string]$v } }
    $utc = { param($v) if ($null -eq $v -or "$v" -eq '') { $null } else { try { ConvertTo-GapsioUtc $v } catch { $null } } }
    $sevOrder = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }

    $accepted = @{}
    foreach ($a in @($Acceptances)) { if ($a -and (Test-GapsioAcceptanceActive -Acceptance $a -Now $Now)) { $accepted[[string]$a.key] = $true } }
    $assigned = @{}
    foreach ($a in @($Assignments)) { if ($a -and (Get-GapsioProp $a 'assignee')) { $assigned[[string]$a.key] = $a.assignee } }

    # Runs per module, newest first
    $runsBy = @{}
    foreach ($r in @($Runs)) {
        if (-not $r) { continue }
        $at = & $utc (Get-GapsioProp $r 'at')
        if (-not $at -or $at -gt $Now) { continue }
        $m = [string](Get-GapsioProp $r 'module')
        if (-not $runsBy.ContainsKey($m)) { $runsBy[$m] = [System.Collections.Generic.List[object]]::new() }
        $runsBy[$m].Add([pscustomobject]@{ at = $at; run = $r })
    }

    $moduleRows = [System.Collections.Generic.List[object]]::new()
    $openFindings = [System.Collections.Generic.List[object]]::new()
    $totOpen = New-GapsioReportCounts; $totPrev = New-GapsioReportCounts; $hasPrev = $false
    $totNew = 0; $totResolved = 0; $totWarnings = 0
    foreach ($m in @($Modules)) {
        $snap = $Latest[$m]
        $list = if ($runsBy.ContainsKey($m)) { @($runsBy[$m] | Sort-Object at -Descending) } else { @() }
        $lastRun = if ($list.Count) { $list[0] } else { $null }
        $lastAt = if ($lastRun) { $lastRun.at } else { & $utc (Get-GapsioProp $snap 'generatedAt') }

        # Open findings now: from the latest run (as counted at run time); without a run entry (Purview preview) from the snapshot
        $open = if ($lastRun) { ConvertTo-GapsioReportCounts (Get-GapsioProp $lastRun.run 'findings') } else { $null }
        if ($null -eq $open -and $snap) {
            $open = New-GapsioReportCounts
            foreach ($f in @(Get-GapsioProp $snap 'findings')) { if ($f -and $open.Contains([string]$f.severity) -and -not $accepted[[string]$f.key]) { $open[[string]$f.severity]++ } }
        }
        $prevRun = @($list | Where-Object { $_.at -le $from }) | Select-Object -First 1
        $prev = if ($prevRun) { ConvertTo-GapsioReportCounts (Get-GapsioProp $prevRun.run 'findings') } else { $null }
        $delta = $null
        if ($open -and $prev) {
            $delta = New-GapsioReportCounts
            foreach ($k in @($delta.Keys)) { $delta[$k] = $open[$k] - $prev[$k]; $totPrev[$k] += $prev[$k] }
            $hasPrev = $true
        }
        if ($open) { foreach ($k in @($totOpen.Keys)) { $totOpen[$k] += $open[$k] } }

        $new = 0; $resolved = 0
        foreach ($c in @($Changes[$m])) {
            if (-not $c -or (Get-GapsioProp $c 'collection') -ne 'findings') { continue }
            $at = & $utc (Get-GapsioProp $c 'at')
            if (-not $at -or $at -lt $from -or $at -gt $Now) { continue }
            switch ([string](Get-GapsioProp $c 'change')) { 'Added' { $new++ } 'Removed' { $resolved++ } }
        }
        $totNew += $new; $totResolved += $resolved
        $warnings = if ($lastRun) { [int](Get-GapsioProp $lastRun.run 'warnings') } else { @(Get-GapsioProp $snap 'warnings' | Where-Object { $_ }).Count }
        $totWarnings += $warnings
        $hours = if ($lastAt) { [int][Math]::Floor(($Now - $lastAt).TotalHours) } else { $null }
        $moduleRows.Add([ordered]@{
                module = $m; name = (Get-GapsioReportModuleName $m $Lang)
                lastRun = $(if ($lastAt) { $lastAt.ToString('o') } else { $null }); hoursSinceRun = $hours
                stale = ($null -eq $lastAt -or ($Now - $lastAt).TotalHours -gt $StaleHours)
                open = $open; previous = $prev; delta = $delta; new = $new; resolved = $resolved; warnings = $warnings
            })

        foreach ($f in @(Get-GapsioProp $snap 'findings')) {
            if (-not $f -or [string]$f.severity -notin 'Critical', 'High' -or $accepted[[string]$f.key]) { continue }
            $openFindings.Add([pscustomobject]@{ f = $f; module = $m })
        }
    }

    $sorted = @($openFindings | Sort-Object { $sevOrder[[string]$_.f.severity] }, { - [int](Get-GapsioProp $_.f 'deviceCount') }, { & $pick $_.f.title })
    $unassigned = @($sorted | Where-Object { -not $assigned.ContainsKey([string]$_.f.key) }).Count
    $top = @($sorted | Select-Object -First 5 | ForEach-Object {
            $a = $assigned[[string]$_.f.key]
            [ordered]@{ severity = [string]$_.f.severity; title = (& $pick $_.f.title); module = $_.module; moduleName = (Get-GapsioReportModuleName $_.module $Lang); assignee = $(if ($a) { [string](Get-GapsioProp $a 'displayName') } else { $null }) }
        })

    # Risk acceptances: expiring soon (still active) and expired (not revoked, not renewed)
    $expiring = [System.Collections.Generic.List[object]]::new(); $expired = [System.Collections.Generic.List[object]]::new()
    foreach ($a in @($Acceptances)) {
        if (-not $a -or (Get-GapsioProp $a 'revokedAt')) { continue }
        $exp = & $utc (Get-GapsioProp $a 'expires')
        if (-not $exp) { continue }
        $end = $exp.Date.AddDays(1)
        $item = [ordered]@{ title = [string](Get-GapsioProp $a 'title'); module = [string](Get-GapsioProp $a 'module'); owner = [string](Get-GapsioProp $a 'owner'); expires = $exp.ToString('yyyy-MM-dd'); daysLeft = [int][Math]::Ceiling(($end - $Now).TotalDays) }
        if ($end -le $Now) { $expired.Add($item) } elseif ($end -le $Now.AddDays($ExpiringDays)) { $expiring.Add($item) }
    }
    $expiringList = @($expiring | Sort-Object { $_.daysLeft })
    $expiredList = @($expired | Sort-Object { $_.daysLeft } -Descending)

    # Licence and update
    $lic = $null
    if ($License) {
        $st = [string](Get-GapsioProp $License 'status')
        $lic = [ordered]@{ status = $st; plan = (Get-GapsioProp $License 'plan'); expires = (Get-GapsioProp $License 'expires'); daysLeft = (Get-GapsioProp $License 'daysLeft'); tier = $Tier; attention = ($st -in 'ExpiringSoon', 'Expired', 'Invalid', 'WrongTenant') }
        $lic.text = switch ($st) {
            'Valid' { if ($lic.expires) { Get-GapsioReportText 'lic.Valid' $Lang @((Format-GapsioReportDate $lic.expires $Lang)) } else { Get-GapsioReportText 'lic.ValidOpen' $Lang } }
            'ExpiringSoon' { Get-GapsioReportText 'lic.ExpiringSoon' $Lang @((Format-GapsioReportDate $lic.expires $Lang), $lic.daysLeft) }
            'Expired' { Get-GapsioReportText 'lic.Expired' $Lang @((Format-GapsioReportDate $lic.expires $Lang)) }
            'Invalid' { Get-GapsioReportText 'lic.Invalid' $Lang }
            'WrongTenant' { Get-GapsioReportText 'lic.WrongTenant' $Lang }
            default { Get-GapsioReportText 'lic.None' $Lang }
        }
    }
    $update = [ordered]@{ current = $CurrentVersion; latest = $null; available = $false; url = $null }
    if ($Release) {
        $relLatest = [string](Get-GapsioProp $Release 'latest')
        $update.latest = $(if ($relLatest) { $relLatest } else { $null })
        $update.available = [bool]($relLatest -and (Compare-GapsioVersion $relLatest $CurrentVersion) -gt 0)
        $u = [string](Get-GapsioProp $Release 'url'); if ($u -match '^https://github\.com/') { $update.url = $u }
    }

    $stale = @($moduleRows | Where-Object { $_.stale } | ForEach-Object { $_.name })
    $attention = [System.Collections.Generic.List[string]]::new()
    if ($stale.Count) { $attention.Add((Get-GapsioReportText 'att.stale' $Lang @($StaleHours, ($stale -join ', ')))) }
    if ($expired.Count) { $attention.Add((Get-GapsioReportText 'att.expired' $Lang @($expired.Count))) }
    if ($expiring.Count) { $attention.Add((Get-GapsioReportText 'att.expiring' $Lang @($expiring.Count, $ExpiringDays))) }
    if ($unassigned) { $attention.Add((Get-GapsioReportText 'att.unassigned' $Lang @($unassigned))) }
    if ($lic -and $lic.attention) { $attention.Add((Get-GapsioReportText 'att.license' $Lang @($lic.text))) }
    if ($update.available) { $attention.Add((Get-GapsioReportText 'att.update' $Lang @($update.latest, $CurrentVersion))) }
    if (@($Errors).Count) { $attention.Add((Get-GapsioReportText 'att.errors' $Lang @((@($Errors) -join '; ')))) }

    $totDelta = $null
    # Totals compare all open findings now with all open findings at the start of the period (modules without an earlier run count from 0)
    if ($hasPrev) { $totDelta = New-GapsioReportCounts; foreach ($k in @($totDelta.Keys)) { $totDelta[$k] = $totOpen[$k] - $totPrev[$k] } }

    [ordered]@{
        schema      = 1
        kind        = 'weeklyReport'
        title       = $(if ($Tenant) { "$(Get-GapsioReportText 'title' $Lang) – $Tenant" } else { Get-GapsioReportText 'title' $Lang })
        tenant      = $(if ($Tenant) { $Tenant } else { $null })
        lang        = $Lang
        generatedAt = $Now.ToString('o')
        period      = [ordered]@{ from = $from.ToString('o'); to = $Now.ToString('o'); days = $PeriodDays; text = (Get-GapsioReportText 'period' $Lang @((Format-GapsioReportDate $from $Lang), (Format-GapsioReportDate $Now $Lang))) }
        tier        = $Tier
        countsOnly  = $community
        portal      = $(if ($Portal) { $Portal } else { $null })
        totals      = [ordered]@{ open = $totOpen; previous = $(if ($hasPrev) { $totPrev } else { $null }); delta = $totDelta; new = $totNew; resolved = $totResolved; unassignedHigh = $unassigned; openHigh = $sorted.Count; warnings = $totWarnings }
        modules     = @($moduleRows)
        stale       = $stale
        staleHours  = $StaleHours
        top         = @(if (-not $community) { $top })
        acceptances = [ordered]@{
            expiringDays = $ExpiringDays; expiringCount = $expiring.Count; expiredCount = $expired.Count
            expiring = @(if (-not $community) { $expiringList }); expired = @(if (-not $community) { $expiredList })
        }
        license     = $lic
        update      = $update
        attention   = @($attention)
        notes       = @($(if ($community) { Get-GapsioReportText 'community' $Lang }))
    }
}

function Get-GapsioReportData {
    <#
    .SYNOPSIS
    Reads the state blobs and builds the report (New-GapsioReport). A blob that cannot be read becomes a line in the
    report, never a failure.
    #>
    param([string]$Lang, [datetime]$Now = [DateTime]::UtcNow)
    $Lang = Get-GapsioReportLanguage $Lang
    $errors = [System.Collections.Generic.List[string]]::new()
    $read = { param($name) try { Get-GapsioBlob -Container 'state' -Name $name } catch { $errors.Add($name); $null } }
    $modules = @(Get-GapsioModules)
    $latest = @{}; $changes = @{}
    foreach ($m in $modules) {
        $latest[$m] = & $read (Get-GapsioAssistantSnapshotName -Module $m)
        if ($m -ne 'purviewpreview') { $changes[$m] = @(& $read "$m-changes.json") }
    }
    $runs = @(& $read 'runs.json')
    $acc = @(); try { $acc = @(Get-GapsioAcceptances -Strict) } catch { $errors.Add('acceptances.json') }
    $asg = @(); try { $asg = @(Get-GapsioAssignments -Strict) } catch { $errors.Add('assignments.json') }
    $lic = $null; try { $lic = Get-GapsioLicense } catch { $lic = $null }
    $tier = Get-GapsioLicenseTier -License $lic
    $release = if ((Get-GapsioSetting -Name 'GAPSIO_UPDATE_CHECK' -Default 'true') -ne 'false') { & $read 'release.json' } else { $null }
    $portal = if ($env:WEBSITE_HOSTNAME) { "https://$($env:WEBSITE_HOSTNAME)/#/report" } else { $null }
    New-GapsioReport -Modules $modules -Runs $runs -Latest $latest -Changes $changes -Acceptances $acc -Assignments $asg -License $lic -Tier $tier -Release $release -Lang $Lang -Now $Now -Portal $portal -Errors @($errors) -Tenant ([string](Get-GapsioTenantLabel))
}

function ConvertTo-GapsioReportPayload {
    <#
    .SYNOPSIS
    Webhook payload: a Teams message with an Adaptive Card 1.4 (same envelope as Send-GapsioNotification) and the plain
    object gapsioReport for Power Automate. -MaxItems and -TitleLength trim the lists so the card stays below the Teams limit.
    #>
    param([Parameter(Mandatory)]$Report, [int]$MaxItems = 10, [int]$TitleLength = 160)
    $r = $Report | ConvertTo-Json -Depth 12 -Compress | ConvertFrom-Json -Depth 12 -AsHashtable
    $L = [string]$r.lang
    $clip = { param($s) $s = [string]$s; if ($TitleLength -gt 0 -and $s.Length -gt $TitleLength) { $s.Substring(0, $TitleLength - 1) + '…' } else { $s } }
    $trim = { param($items) @(@($items) | Where-Object { $_ } | Select-Object -First $MaxItems | ForEach-Object { if ($_.Contains('title')) { $_.title = & $clip $_.title }; $_ }) }
    $r.top = @(& $trim $r.top)
    $r.acceptances.expiring = @(& $trim $r.acceptances.expiring)
    $r.acceptances.expired = @(& $trim $r.acceptances.expired)

    $tb = { param($text, $extra) $o = @{ type = 'TextBlock'; text = [string]$text; wrap = $true }; if ($extra) { foreach ($k in $extra.Keys) { $o[$k] = $extra[$k] } }; $o }
    $signed = { param($n) if ($null -eq $n) { '–' } elseif ($n -gt 0) { "+$n" } else { [string]$n } }
    $body = [System.Collections.Generic.List[object]]::new()
    $body.Add((& $tb $r.title @{ weight = 'Bolder'; size = 'Large' }))
    $body.Add((& $tb $r.period.text @{ isSubtle = $true; spacing = 'None' }))

    # Attention first: what a manager has to act on
    $att = @($r.attention)
    $attItems = if ($att.Count) { @($att | ForEach-Object { & $tb "• $_" @{ spacing = 'Small' } }) } else { @(& $tb (Get-GapsioReportText 'att.none' $L) @{ spacing = 'Small' }) }
    $body.Add(@{ type = 'Container'; style = $(if ($att.Count) { 'attention' } else { 'good' }); spacing = 'Medium'; items = @(@(& $tb (Get-GapsioReportText 'attention' $L) @{ weight = 'Bolder' }) + $attItems) })

    # Open findings per severity with the change against the start of the period
    $body.Add((& $tb (Get-GapsioReportText 'open' $L) @{ weight = 'Bolder'; spacing = 'Medium' }))
    $cols = foreach ($s in 'Critical', 'High', 'Medium', 'Low') {
        $d = if ($r.totals.delta) { & $signed $r.totals.delta[$s] } else { '–' }
        @{ type = 'Column'; width = 'stretch'; items = @(
                (& $tb ([string]$r.totals.open[$s]) @{ size = 'ExtraLarge'; weight = 'Bolder'; color = $(if ($s -in 'Critical', 'High' -and $r.totals.open[$s] -gt 0) { 'Attention' } else { 'Default' }); horizontalAlignment = 'Center' })
                (& $tb (Get-GapsioReportText "sev.$s" $L) @{ spacing = 'None'; horizontalAlignment = 'Center' })
                (& $tb $d @{ spacing = 'None'; isSubtle = $true; size = 'Small'; horizontalAlignment = 'Center' })) }
    }
    $body.Add(@{ type = 'ColumnSet'; columns = @($cols) })
    $deltaNote = if ($r.totals.delta) { Get-GapsioReportText 'delta' $L @($r.period.days) } else { Get-GapsioReportText 'delta.none' $L }
    $body.Add((& $tb $deltaNote @{ isSubtle = $true; size = 'Small'; spacing = 'None'; horizontalAlignment = 'Center' }))

    $facts = @(
        @{ title = (Get-GapsioReportText 'fact.new' $L @($r.period.days)); value = [string]$r.totals.new }
        @{ title = (Get-GapsioReportText 'fact.resolved' $L @($r.period.days)); value = [string]$r.totals.resolved }
        @{ title = (Get-GapsioReportText 'fact.unassigned' $L); value = [string]$r.totals.unassignedHigh }
        @{ title = (Get-GapsioReportText 'fact.warnings' $L); value = [string]$r.totals.warnings })
    if ($r.license) { $facts += @{ title = (Get-GapsioReportText 'fact.license' $L); value = [string]$r.license.text } }
    if ($r.update) { $facts += @{ title = (Get-GapsioReportText 'fact.version' $L); value = $(if ($r.update.available) { Get-GapsioReportText 'ver.update' $L @($r.update.current, $r.update.latest) } elseif ($r.update.latest) { Get-GapsioReportText 'ver.current' $L @($r.update.current) } else { [string]$r.update.current }) } }
    $body.Add(@{ type = 'FactSet'; spacing = 'Medium'; facts = $facts })

    # Modules as a table: one ColumnSet per row with the same weighted widths
    $row = { param($cells, $bold, $color)
        $widths = @(3, 3, 2, 2, 3)
        @{ type = 'ColumnSet'; spacing = 'Small'; columns = @(for ($i = 0; $i -lt $cells.Count; $i++) { @{ type = 'Column'; width = [string]$widths[$i]; items = @(& $tb $cells[$i] @{ size = 'Small'; weight = $(if ($bold) { 'Bolder' } else { 'Default' }); color = $(if ($i -eq 4 -and $color) { $color } else { 'Default' }) }) } }) }
    }
    $body.Add((& $tb (Get-GapsioReportText 'modules' $L) @{ weight = 'Bolder'; spacing = 'Medium' }))
    $body.Add((& $row @((Get-GapsioReportText 'col.module' $L), (Get-GapsioReportText 'col.open' $L), (Get-GapsioReportText 'col.delta' $L), (Get-GapsioReportText 'col.newres' $L), (Get-GapsioReportText 'col.lastrun' $L)) $true $null))
    foreach ($m in @($r.modules)) {
        $o = $m.open; $openText = if ($o) { "$($o.Critical)/$($o.High)/$($o.Medium)/$($o.Low)" } else { '–' }
        $dt = if ($m.delta) { & $signed ($m.delta.Critical + $m.delta.High + $m.delta.Medium + $m.delta.Low) } else { '–' }
        $body.Add((& $row @($m.name, $openText, $dt, "$($m.new)/$($m.resolved)", (Format-GapsioReportDate $m.lastRun $L -Time)) $false $(if ($m.stale) { 'Attention' } else { $null })))
    }

    # Top findings (titles only with a licence)
    $body.Add((& $tb (Get-GapsioReportText 'top' $L) @{ weight = 'Bolder'; spacing = 'Medium' }))
    if ($r.countsOnly) { $body.Add((& $tb (Get-GapsioReportText 'top.count' $L @($r.totals.openHigh)) @{ spacing = 'Small' })) }
    elseif (-not @($r.top).Count) { $body.Add((& $tb (Get-GapsioReportText 'top.none' $L) @{ spacing = 'Small' })) }
    else {
        foreach ($t in @($r.top)) {
            $who = if ($t.assignee) { "→ $($t.assignee)" } else { Get-GapsioReportText 'assignee.none' $L }
            $body.Add((& $tb "**$(Get-GapsioReportText "sev.$($t.severity)" $L)** · $($t.title) · $($t.moduleName) · $who" @{ spacing = 'Small' }))
        }
    }

    # Risk acceptances
    foreach ($kind in 'expiring', 'expired') {
        $count = $r.acceptances["${kind}Count"]
        if (-not $count) { continue }
        $head = if ($kind -eq 'expiring') { Get-GapsioReportText 'acc.expiring' $L @($r.acceptances.expiringDays) } else { Get-GapsioReportText 'acc.expired' $L }
        $body.Add((& $tb "$head`: $count" @{ weight = 'Bolder'; spacing = 'Medium' }))
        $items = @($r.acceptances[$kind])
        foreach ($a in $items) { $body.Add((& $tb (Get-GapsioReportText 'acc.item' $L @($a.title, (Get-GapsioReportModuleName $a.module $L), $(if ($a.owner) { $a.owner } else { '–' }), (Format-GapsioReportDate $a.expires $L))) @{ spacing = 'Small'; size = 'Small' })) }
        if ($items.Count -and $count -gt $items.Count) { $body.Add((& $tb (Get-GapsioReportText 'more' $L @($count - $items.Count)) @{ spacing = 'None'; size = 'Small'; isSubtle = $true })) }
    }
    foreach ($n in @($r.notes)) { if ($n) { $body.Add((& $tb $n @{ isSubtle = $true; size = 'Small'; spacing = 'Medium' })) } }

    $card = [ordered]@{ '$schema' = 'http://adaptivecards.io/schemas/adaptive-card.json'; type = 'AdaptiveCard'; version = '1.4'; body = @($body); msteams = @{ width = 'Full' } }
    if ($r.portal) { $card.actions = @(@{ type = 'Action.OpenUrl'; title = (Get-GapsioReportText 'open.portal' $L); url = $r.portal }) }
    [ordered]@{
        type = 'message'; attachments = @(@{ contentType = 'application/vnd.microsoft.card.adaptive'; content = $card })
        gapsioReport = $r
    }
}

function Get-GapsioReportPayloadJson {
    # Payload as JSON below the size limit: lists and titles are trimmed step by step until it fits.
    param([Parameter(Mandatory)]$Report, [int]$MaxBytes = $script:GapsioReportMaxBytes)
    $json = $null
    foreach ($step in @(@(10, 160), @(5, 120), @(3, 80), @(1, 60), @(0, 40))) {
        $json = ConvertTo-Json -InputObject (ConvertTo-GapsioReportPayload -Report $Report -MaxItems $step[0] -TitleLength $step[1]) -Depth 20 -Compress
        if ([Text.Encoding]::UTF8.GetByteCount($json) -le $MaxBytes) { break }
    }
    $json
}

function Send-GapsioReport {
    <#
    .SYNOPSIS
    Sends the weekly report to GAPSIO_REPORT_WEBHOOK (or GAPSIO_NOTIFY_WEBHOOK with the value 'notify'). Off unless
    the setting is set; https only. A scheduled report is sent at most once within 20 hours (the timer may fire twice);
    -Force (test send from the portal) skips that check and does not move the marker. The result is stored in
    state/report-last.json – with the report that was sent, never with the webhook URL.
    #>
    param([switch]$Force, [ValidateSet('schedule', 'test')][string]$Trigger = 'schedule', [string]$By, [string]$Lang, [datetime]$Now = [DateTime]::UtcNow)
    $hook = Get-GapsioReportWebhook
    if (-not $hook.configured) { return [pscustomobject]@{ result = 'disabled'; message = 'GAPSIO_REPORT_WEBHOOK is not set.' } }
    if (-not $hook.valid) {
        $msg = if ($hook.source -eq 'notify' -and -not $hook.url) { 'GAPSIO_REPORT_WEBHOOK=notify, but GAPSIO_NOTIFY_WEBHOOK is not set.' } else { 'GAPSIO_REPORT_WEBHOOK must be an https URL.' }
        Add-GapsioWarning $msg
        return [pscustomobject]@{ result = 'invalid'; message = $msg }
    }
    $last = $null
    try { $last = Get-GapsioBlob -Container 'state' -Name 'report-last.json' } catch { Write-Warning "Weekly report: last report could not be read: $($_.Exception.Message)" }
    $lastScheduled = $null
    if ($last -and (Get-GapsioProp $last 'lastScheduledAt')) { try { $lastScheduled = ConvertTo-GapsioUtc $last.lastScheduledAt } catch { $lastScheduled = $null } }
    if (-not $Force -and $lastScheduled -and $lastScheduled -gt $Now.ToUniversalTime().AddHours(-$script:GapsioReportMinHours)) {
        Write-Information "Weekly report already sent at $($lastScheduled.ToString('o')) – skipped." -InformationAction Continue
        return [pscustomobject]@{ result = 'skipped'; message = "Already sent at $($lastScheduled.ToString('o'))."; lastScheduledAt = $lastScheduled.ToString('o') }
    }

    $report = Get-GapsioReportData -Lang $Lang -Now $Now
    $json = Get-GapsioReportPayloadJson -Report $report
    $bytes = [Text.Encoding]::UTF8.GetByteCount($json)
    $result = 'sent'; $err = $null
    try { Invoke-RestMethod -Method Post -Uri $hook.url -ContentType 'application/json; charset=utf-8' -Body $json -TimeoutSec 30 | Out-Null }
    catch {
        $result = 'failed'
        # The error text can echo the request URL, whose query carries the webhook signature
        $err = ([string]$_.Exception.Message) -replace 'https?://\S+', '<webhook>'
        if ($err.Length -gt 300) { $err = $err.Substring(0, 300) }
        Add-GapsioWarning "Weekly report webhook failed: $err"
    }
    $at = $Now.ToUniversalTime().ToString('o')
    $record = [ordered]@{
        at = $at; result = $result; trigger = $Trigger; by = $(if ($By) { $By } else { $null }); source = $hook.source; lang = $report.lang; bytes = $bytes; error = $err
        lastScheduledAt = $(if ($Trigger -eq 'schedule' -and $result -eq 'sent') { $at } elseif ($lastScheduled) { $lastScheduled.ToString('o') } else { $null })
        report = $report
    }
    try { Set-GapsioBlob -Container 'state' -Name 'report-last.json' -Object $record -Depth 16 } catch { Write-Warning "Weekly report: result could not be stored: $($_.Exception.Message)" }
    [pscustomobject]@{ result = $result; at = $at; trigger = $Trigger; bytes = $bytes; error = $err; lastScheduledAt = $record.lastScheduledAt }
}

function Get-GapsioReportStatus {
    <#
    .SYNOPSIS
    Report settings and the last result for the portal. Never contains the webhook URL.
    #>
    $hook = Get-GapsioReportWebhook
    $last = $null
    try { $last = Get-GapsioBlob -Container 'state' -Name 'report-last.json' } catch { $last = $null }
    [ordered]@{
        configured = [bool]$hook.configured; valid = [bool]$hook.valid; source = $hook.source
        schedule = (Get-GapsioSetting -Name 'GAPSIO_REPORT_SCHEDULE' -Default $script:GapsioReportDefaultSchedule)
        lang = (Get-GapsioReportLanguage); minHours = $script:GapsioReportMinHours
        last = $(if ($last) { [ordered]@{ at = $last.at; result = $last.result; trigger = $last.trigger; by = $last.by; source = $last.source; lang = $last.lang; bytes = $last.bytes; error = $last.error; lastScheduledAt = $last.lastScheduledAt } } else { $null })
    }
}
