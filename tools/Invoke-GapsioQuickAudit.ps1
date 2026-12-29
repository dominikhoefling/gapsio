#Requires -Version 7.2
<#
.SYNOPSIS
    Zero-deployment, read-only 30-second Microsoft Defender, Entra ID & MDO Quick Audit.

.DESCRIPTION
    Runs locally or in Azure Cloud Shell using your existing "az login" session – no Function App,
    no Storage Account, no app registration, no third-party PowerShell modules, no writes.
    Produces a single self-contained HTML report with severity KPIs, top 5 priority findings,
    ISO/IEC 27001:2022 and NIS2 Art. 21(2) / BSIG § 30 tags.

    Checks (every check degrades gracefully to "Skipped" if the signed-in account lacks permission):
      1. Defender AV exclusions & DisableLocalAdminMerge (Intune Settings Catalog / Device Configs)
      2. ASR rules stuck in Audit or Off mode (Intune)
      3. Conditional Access gaps (device code flow, legacy auth, report-only policies, agent-user note)
      4. Standing privileged Entra roles (Global Administrator / Security Administrator)
      5. Endpoint health & ClickFix readiness via Advanced Hunting (optional: ThreatHunting.Read.All)
      6. MDO inbox threats & Purview BehaviorInfo alert tuning (optional: ThreatHunting.Read.All)

.EXAMPLE
    az login
    ./tools/Invoke-GapsioQuickAudit.ps1 -Lang de -OpenReport

.EXAMPLE
    ./tools/Invoke-GapsioQuickAudit.ps1 -OutFile ./gapsio-quick-audit.html
#>
[CmdletBinding()]
param(
    [ValidateSet('en', 'de')][string]$Lang = 'en',
    [string]$OutFile,
    [string]$AccessToken,
    [switch]$OpenReport,
    [switch]$NoRun
)

Set-StrictMode -Version Latest

function Get-QuickAuditProp {
    param($Obj, [string]$Name, $Default = $null)
    if ($null -eq $Obj) { return $Default }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name)) { return $Obj[$Name] }
        return $Default
    }
    $p = $Obj.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    $Default
}

function Invoke-QuickGraph {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Token,
        [string]$Method = 'GET',
        $Body = $null,
        [switch]$Beta
    )
    $base = if ($Beta) { 'https://graph.microsoft.com/beta' } else { 'https://graph.microsoft.com/v1.0' }
    $uri = if ($Path -match '^https://') { $Path } else { "$base/$($Path.TrimStart('/'))" }
    $headers = @{ Authorization = "Bearer $Token"; Accept = 'application/json' }
    $params = @{ Method = $Method; Uri = $uri; Headers = $headers; ErrorAction = 'Stop'; TimeoutSec = 45 }
    if ($null -ne $Body) {
        $params['ContentType'] = 'application/json'
        $params['Body'] = ($Body | ConvertTo-Json -Depth 12 -Compress)
    }
    try {
        $resp = Invoke-RestMethod @params
        return [ordered]@{ ok = $true; status = 200; data = $resp; error = $null }
    }
    catch {
        $code = 0
        try { $code = [int]$_.Exception.Response.StatusCode } catch { }
        return [ordered]@{ ok = $false; status = $code; data = $null; error = [string]$_.Exception.Message }
    }
}

function Get-QuickGraphAll {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Token, [switch]$Beta, [int]$MaxPages = 10)
    $items = [System.Collections.Generic.List[object]]::new()
    $next = $Path
    for ($i = 0; $i -lt $MaxPages -and $next; $i++) {
        $r = Invoke-QuickGraph -Path $next -Token $Token -Beta:$Beta
        if (-not $r.ok) { return [ordered]@{ ok = $false; status = $r.status; items = @(); error = $r.error } }
        $vals = @(Get-QuickAuditProp $r.data 'value' @())
        foreach ($v in $vals) { if ($null -ne $v) { $items.Add($v) } }
        $next = [string](Get-QuickAuditProp $r.data '@odata.nextLink' '')
    }
    [ordered]@{ ok = $true; status = 200; items = @($items.ToArray()); error = $null }
}

function Get-QuickAuditFindings {
    <#
    .SYNOPSIS
    Pure analysis function turning collected Graph & hunting objects into bilingual findings + summary.
    #>
    [CmdletBinding()]
    param(
        $Policies = $null,
        $CaPolicies = $null,
        $GlobalAdminAssignments = $null,
        $SecurityAdminAssignments = $null,
        $Hunting = $null
    )
    $findings = [System.Collections.Generic.List[object]]::new()
    $checks = [System.Collections.Generic.List[object]]::new()
    $addF = {
        param([string]$Id, [string]$Sev, [string]$Area, [string]$Controls, [string]$EnT, [string]$DeT, [string]$EnD, [string]$DeD, [string]$EnF, [string]$DeF)
        $findings.Add([ordered]@{
            id       = $Id
            severity = $Sev
            area     = $Area
            controls = $Controls
            title    = [ordered]@{ en = $EnT; de = $DeT }
            detail   = [ordered]@{ en = $EnD; de = $DeD }
            fix      = [ordered]@{ en = $EnF; de = $DeF }
        })
    }

    # 1. Defender exclusions & DisableLocalAdminMerge + ASR (Intune Settings Catalog)
    if ($null -eq $Policies) {
        $checks.Add([ordered]@{ area = 'Endpoint (Intune)'; status = 'skipped'; note = 'No permission / not collected' })
    }
    else {
        $polArr = @($Policies)
        $broadExcl = [System.Collections.Generic.List[string]]::new()
        $mergeOffFound = $false
        $mergeSetFound = $false
        $asrAudit = 0
        $asrOff = 0
        $asrBlock = 0
        $broadRx = '(?i)^([a-z]:\\?\*?|%userprofile%|%systemdrive%\\?\*?|\\?\*\.(exe|dll|sys|ps1|bat|cmd)|powershell(\.exe)?|cmd(\.exe)?)$'

        foreach ($p in $polArr) {
            $pName = [string](Get-QuickAuditProp $p 'name' 'Unnamed policy')
            $settings = @(Get-QuickAuditProp $p 'settings' @())
            $rawJson = ($settings | ConvertTo-Json -Depth 12 -Compress)
            if ($rawJson -match 'disablelocaladminmerge') {
                $mergeSetFound = $true
                if ($rawJson -match 'disablelocaladminmerge[^}]{0,120}(_0|"false"|:\s*0)') { $mergeOffFound = $true }
            }
            foreach ($s in $settings) {
                $si = Get-QuickAuditProp $s 'settingInstance'
                if (-not $si) { continue }
                $defId = [string](Get-QuickAuditProp $si 'settingDefinitionId' '')
                if ($defId -match 'excluded(paths|extensions|processes)') {
                    $col = @(Get-QuickAuditProp $si 'simpleSettingCollectionValue' @())
                    foreach ($c in $col) {
                        $v = ([string](Get-QuickAuditProp $c 'value' '')).Trim()
                        if ($v -and $v -match $broadRx) { $broadExcl.Add("$v ($pName)") }
                    }
                }
                if ($defId -match 'attacksurfacereductionrules') {
                    $groupCols = @(Get-QuickAuditProp $si 'groupSettingCollectionValue' @())
                    foreach ($g in $groupCols) {
                        $children = @(Get-QuickAuditProp $g 'children' @())
                        foreach ($ch in $children) {
                            $cv = Get-QuickAuditProp $ch 'choiceSettingValue'
                            $val = [string](Get-QuickAuditProp $cv 'value' '')
                            if ($val -match '_block$|_1$') { $asrBlock++ }
                            elseif ($val -match '_audit$|_2$') { $asrAudit++ }
                            elseif ($val -match '_off$|_0$') { $asrOff++ }
                        }
                    }
                }
            }
        }
        $checks.Add([ordered]@{ area = 'Endpoint (Intune)'; status = 'ok'; note = "$($polArr.Count) policy/policies inspected" })

        if ($broadExcl.Count -gt 0) {
            $sample = (@($broadExcl | Select-Object -Unique -First 5)) -join ', '
            & $addF 'qa.broad_exclusions' 'High' 'Endpoint' 'ISO A.8.7 · NIS2 (g)' `
                "$($broadExcl.Count) broad Defender exclusion(s) found in Intune" `
                "$($broadExcl.Count) breite Defender-Exclusion(s) in Intune gefunden" `
                "Risky exclusions disable detection across wide scopes: $sample." `
                "Riskante Ausschlüsse blenden die Erkennung großflächig aus: $sample." `
                'Narrow exclusions to specific application paths, remove wildcards/system roots and check 30-day usage before keeping.' `
                'Ausschlüsse auf konkrete Anwendungspfade eingrenzen, Platzhalter/Systemordner entfernen und 30-Tage-Nutzung prüfen.'
        }
        if (-not $mergeSetFound -or $mergeOffFound) {
            & $addF 'qa.local_admin_merge' 'High' 'Endpoint' 'ISO A.8.7 · ISO A.8.9 · NIS2 (g)' `
                'Local Defender exclusions are not blocked (DisableLocalAdminMerge)' `
                'Lokale Defender-Exclusions sind nicht gesperrt (DisableLocalAdminMerge)' `
                'No active Intune policy enforces DisableLocalAdminMerge=true (or it is explicitly disabled), allowing local admins to add AV exclusions undetected.' `
                'Keine aktive Intune-Richtlinie erzwingt DisableLocalAdminMerge=true (oder sie ist deaktiviert) – lokale Admins können AV-Exclusions unbemerkt hinzufügen.' `
                'Deploy DisableLocalAdminMerge = true via Intune Endpoint Security Antivirus policy (and merge policy for macOS/Linux).' `
                'DisableLocalAdminMerge = true per Intune-Antivirus-Richtlinie setzen (sowie Merge-Policy für macOS/Linux).'
        }
        if ($asrAudit -gt 0 -or $asrOff -gt 0) {
            $sev = if ($asrOff -gt 0 -and $asrBlock -eq 0) { 'High' } else { 'Medium' }
            & $addF 'qa.asr_audit_or_off' $sev 'Endpoint' 'ISO A.8.7 · NIS2 (g)' `
                "ASR rules not enforced in Block mode ($asrAudit Audit, $asrOff Off, $asrBlock Block)" `
                "ASR-Regeln nicht im Block-Modus ($asrAudit Audit, $asrOff Aus, $asrBlock Block)" `
                'Audit or disabled Attack Surface Reduction rules log telemetry without stopping credential theft, Office macros or ransomware vectors.' `
                'ASR-Regeln im Audit- oder Aus-Modus stoppen weder Credential Theft noch Office-Makros oder Ransomware-Vektoren.' `
                'Review 30-day audit hits in Advanced Hunting and promote clean ASR rules to Block mode.' `
                '30-Tage-Audit-Treffer in Advanced Hunting prüfen und saubere ASR-Regeln auf Block-Modus umstellen.'
        }
    }

    # 2. Conditional Access gaps
    if ($null -eq $CaPolicies) {
        $checks.Add([ordered]@{ area = 'Conditional Access'; status = 'skipped'; note = 'No permission / not collected' })
    }
    else {
        $caArr = @($CaPolicies)
        $enabledCa = @($caArr | Where-Object { (Get-QuickAuditProp $_ 'state' '') -eq 'enabled' })
        $reportOnly = @($caArr | Where-Object { (Get-QuickAuditProp $_ 'state' '') -eq 'enabledForReportingButNotEnforced' })
        $blocksDeviceCode = $false
        $blocksLegacy = $false
        $adminPhishRes = $false
        $allNoExclude = 0

        foreach ($c in $enabledCa) {
            $cond = Get-QuickAuditProp $c 'conditions'
            $grant = Get-QuickAuditProp $c 'grantControls'
            $builtIn = @(Get-QuickAuditProp $grant 'builtInControls' @())
            $isBlock = $builtIn -contains 'block'
            $authFlows = Get-QuickAuditProp $cond 'authenticationFlows'
            $transfer = [string](Get-QuickAuditProp $authFlows 'transferMethods' '')
            if ($isBlock -and $transfer -match 'deviceCodeFlow') { $blocksDeviceCode = $true }
            $clientTypes = @(Get-QuickAuditProp $cond 'clientAppTypes' @())
            if ($isBlock -and (($clientTypes -contains 'exchangeActiveSync') -or ($clientTypes -contains 'other'))) { $blocksLegacy = $true }
            $users = Get-QuickAuditProp $cond 'users'
            $incRoles = @(Get-QuickAuditProp $users 'includeRoles' @())
            $incUsers = @(Get-QuickAuditProp $users 'includeUsers' @())
            $excUsers = @(Get-QuickAuditProp $users 'excludeUsers' @())
            $excGroups = @(Get-QuickAuditProp $users 'excludeGroups' @())
            $authStrength = Get-QuickAuditProp $grant 'authenticationStrength'
            if ($incRoles.Count -gt 0 -and $null -ne $authStrength) { $adminPhishRes = $true }
            if (($incUsers -contains 'All') -and $excUsers.Count -eq 0 -and $excGroups.Count -eq 0) { $allNoExclude++ }
        }
        $checks.Add([ordered]@{ area = 'Conditional Access'; status = 'ok'; note = "$($enabledCa.Count) enabled, $($reportOnly.Count) report-only" })

        if (-not $blocksDeviceCode) {
            & $addF 'qa.ca_device_code' 'Medium' 'Identity' 'ISO A.5.15 · A.8.5 · NIS2 (j)' `
                'No enforced Conditional Access policy blocks Device Code Flow' `
                'Keine aktive Conditional-Access-Policy blockiert Device Code Flow' `
                'OAuth Device Code Flow is commonly abused for phishing tokens and silently used by local AI coding agents.' `
                'OAuth Device Code Flow wird häufig für Token-Phishing missbraucht und teils von lokalen KI-Coding-Agents genutzt.' `
                'Create an enforced CA policy blocking authenticationFlows = deviceCodeFlow (exclude emergency break-glass accounts).' `
                'Aktive CA-Richtlinie zum Blockieren von authenticationFlows = deviceCodeFlow anlegen (Notfallkonten ausschließen).'
        }
        if (-not $blocksLegacy) {
            & $addF 'qa.ca_legacy_auth' 'High' 'Identity' 'ISO A.5.15 · A.8.5 · NIS2 (j)' `
                'No enforced Conditional Access policy blocks Legacy Authentication' `
                'Keine aktive Conditional-Access-Policy blockiert Legacy Authentication' `
                'Legacy authentication protocols bypass modern MFA prompts and remain a top initial-access path.' `
                'Legacy-Authentifizierungsprotokolle umgehen moderne MFA-Abfragen und bleiben ein Haupteinfallstor.' `
                'Enable a CA policy blocking clientAppTypes exchangeActiveSync and other for All users.' `
                'CA-Richtlinie zum Blockieren von clientAppTypes exchangeActiveSync und other für alle Benutzer aktivieren.'
        }
        if (-not $adminPhishRes) {
            & $addF 'qa.ca_admin_phish_resistant' 'High' 'Identity' 'ISO A.5.15 · A.8.2 · NIS2 (j)' `
                'No Conditional Access policy enforces phishing-resistant MFA for admin roles' `
                'Keine CA-Richtlinie erzwingt phishing-resistente MFA für Admin-Rollen' `
                'Privileged role assignments without an Authentication Strength (FIDO2 / passkey / WHfB) remain exposed to adversary-in-the-middle phishing.' `
                'Privilegierte Rollen ohne Authentication Strength (FIDO2 / Passkey / WHfB) bleiben anfällig für AiTM-Phishing.' `
                'Assign phishing-resistant MFA authentication strength to all privileged directory roles.' `
                'Phishing-resistente MFA Authentication Strength für alle privilegierten Rollen erzwingen.'
        }
        if ($reportOnly.Count -gt 0) {
            & $addF 'qa.ca_report_only' 'Low' 'Identity' 'ISO A.5.15 · NIS2 (f)' `
                "$($reportOnly.Count) Conditional Access policy/policies remain in report-only mode" `
                "$($reportOnly.Count) Conditional-Access-Policy/-Policies verharren im Report-only-Modus" `
                'Report-only policies generate logs but do not enforce access decisions.' `
                'Report-only-Policies schreiben Logs, setzen Zugriffsentscheidungen aber nicht durch.' `
                'Review sign-in logs for each report-only policy and promote tested policies to Enabled.' `
                'Sign-in-Logs je Report-only-Policy prüfen und getestete Richtlinien auf Aktiv umstellen.'
        }
        if ($allNoExclude -gt 0) {
            & $addF 'qa.ca_no_breakglass' 'Medium' 'Identity' 'ISO A.5.15 · NIS2 (b)' `
                "$allNoExclude CA policy/policies target All users without any exclusion" `
                "$allNoExclude CA-Policy/-Policies zielen auf Alle Benutzer ohne Ausschluss" `
                'Policies targeting All users with zero excluded accounts/groups risk locking out emergency break-glass accounts.' `
                'Richtlinien für Alle Benutzer ohne ausgeschlossene Konten/Gruppen bergen Lockout-Risiko für Notfallkonten.' `
                'Verify dedicated break-glass accounts are excluded and monitored.' `
                'Dedizierte Notfallkonten (Break-Glass) ausschließen und überwachen.'
        }
    }

    # 3. Standing privileged roles
    if ($null -eq $GlobalAdminAssignments) {
        $checks.Add([ordered]@{ area = 'Privileged Roles'; status = 'skipped'; note = 'No permission / not collected' })
    }
    else {
        $gaCount = @($GlobalAdminAssignments).Count
        $saCount = if ($null -ne $SecurityAdminAssignments) { @($SecurityAdminAssignments).Count } else { 0 }
        $checks.Add([ordered]@{ area = 'Privileged Roles'; status = 'ok'; note = "$gaCount active GA, $saCount active Security Admin" })
        if ($gaCount -gt 4) {
            & $addF 'qa.standing_ga' 'High' 'Identity' 'ISO A.8.2 · NIS2 (i)' `
                "$gaCount permanent Global Administrator assignment(s) (target: <= 4)" `
                "$gaCount dauerhafte Global-Administrator-Zuweisung(en) (Ziel: <= 4)" `
                'Microsoft recommends keeping fewer than 5 Global Administrators and converting others to PIM-eligible assignments.' `
                'Microsoft empfiehlt weniger als 5 Globale Administratoren und die Umstellung auf PIM-berechtigte Zuweisungen.' `
                'Move standing Global Administrators to PIM eligible with approval and MFA, keeping only two break-glass accounts permanent.' `
                'Dauerhafte Global Admins in PIM eligible mit Freigabe und MFA überführen; nur zwei Notfallkonten dauerhaft belassen.'
        }
        if ($saCount -gt 3) {
            & $addF 'qa.standing_secadmin' 'Medium' 'Identity' 'ISO A.8.2 · NIS2 (i)' `
                "$saCount permanent Security Administrator assignment(s)" `
                "$saCount dauerhafte Security-Administrator-Zuweisung(en)" `
                'Permanent Security Administrators bypass Defender XDR unified RBAC least privilege.' `
                'Dauerhafte Security Administratoren umgehen das Least-Privilege-Prinzip von Defender XDR Unified RBAC.' `
                'Transition operators to PIM-eligible or scoped Defender XDR Unified RBAC roles.' `
                'Operatoren auf PIM eligible oder eingegrenzte Defender-XDR-Unified-RBAC-Rollen umstellen.'
        }
    }

    # 4. Optional Advanced Hunting signals (Endpoint Health + ClickFix + MDO + Purview BehaviorInfo)
    if ($null -eq $Hunting) {
        $checks.Add([ordered]@{ area = 'Advanced Hunting'; status = 'skipped'; note = 'ThreatHunting.Read.All not granted' })
    }
    else {
        $checks.Add([ordered]@{ area = 'Advanced Hunting'; status = 'ok'; note = 'Endpoint, MDO & Purview signals checked' })
        $tpOff = [int](Get-QuickAuditProp $Hunting 'tamperOff' 0)
        $passive = [int](Get-QuickAuditProp $Hunting 'passiveMode' 0)
        $clickFixOld = [int](Get-QuickAuditProp $Hunting 'clickFixOutdated' 0)
        $mdoInbox = [int](Get-QuickAuditProp $Hunting 'mdoThreatsInInbox' 0)
        $dlpBeh = [int](Get-QuickAuditProp $Hunting 'dlpBehaviors' 0)
        $dlpAlerts = [int](Get-QuickAuditProp $Hunting 'dlpAlerts' 0)

        if ($tpOff -gt 0) {
            & $addF 'qa.tamper_off' 'High' 'Endpoint' 'ISO A.8.1 · A.8.7 · NIS2 (g)' `
                "$tpOff device(s) have Tamper Protection turned off" `
                "$tpOff Gerät(e) haben Manipulationsschutz (Tamper Protection) deaktiviert" `
                'Without Tamper Protection, malware or local admins can disable Defender Antivirus and clear exclusions undetected.' `
                'Ohne Manipulationsschutz können Schadsoftware oder lokale Admins Defender deaktivieren.' `
                'Enable Tamper Protection tenant-wide and investigate excluded/overridden device groups.' `
                'Manipulationsschutz mandantenweit aktivieren und abweichende Gerätegruppen untersuchen.'
        }
        if ($passive -gt 0) {
            & $addF 'qa.passive_mode' 'Medium' 'Endpoint' 'ISO A.8.7 · NIS2 (f)' `
                "$passive device(s) run Defender Antivirus in Passive mode" `
                "$passive Gerät(e) betreiben Defender Antivirus im passiven Modus" `
                'Passive mode means Defender does not remediate threats automatically unless a third-party AV/EDR actively protects the endpoint.' `
                'Im passiven Modus bereinigt Defender Bedrohungen nicht selbstständig – prüfen Sie den aktiven AV/EDR-Schutz.' `
                'Verify whether a third-party AV is intentional or switch devices back to Active mode.' `
                'Prüfen, ob ein Drittanbieter-AV beabsichtigt ist, oder auf Aktiv-Modus umstellen.'
        }
        if ($clickFixOld -gt 0) {
            & $addF 'qa.clickfix_outdated' 'Medium' 'Endpoint' 'ISO A.8.8 · NIS2 (e)' `
                "$clickFixOld Windows device(s) below Defender platform 4.18.2608 (ClickFix)" `
                "$clickFixOld Windows-Gerät(e) unter Defender-Plattform 4.18.2608 (ClickFix)" `
                'Older platform builds lack clipboard protection readiness (DefenderSessionHelper.exe) against ClickFix paste-and-run lures.' `
                'Älteren Plattform-Builds fehlt die Bereitschaft für den ClickFix-Zwischenablageschutz (DefenderSessionHelper.exe).' `
                'Update the Microsoft Defender Antivirus platform channel on affected Windows clients.' `
                'Microsoft Defender Antivirus-Plattformkanal auf den betroffenen Windows-Clients aktualisieren.'
        }
        if ($mdoInbox -gt 0) {
            & $addF 'qa.mdo_inbox' 'High' 'Office 365' 'ISO A.8.7 · A.5.23 · NIS2 (g)' `
                "$mdoInbox phishing/malware email(s) still sitting in user inboxes (30d)" `
                "$mdoInbox Phishing-/Malware-Mail(s) liegen noch in Posteingängen (30T)" `
                'Messages currently rated Phish or Malware remain in Inbox – ZAP may be off or bypassed by an allow policy or safe sender entry.' `
                'Als Phishing/Malware eingestufte Mails liegen weiter im Posteingang – ZAP ist aus oder wurde übersteuert.' `
                'Purge messages in Threat Explorer and check Tenant Allow/Block List, transport rules and Safe Senders.' `
                'Mails im Threat Explorer bereinigen und Allow-Listen, Transportregeln sowie sichere Absender prüfen.'
        }
        if ($dlpBeh -gt 0 -and $dlpAlerts -eq 0) {
            & $addF 'qa.dlp_behaviors' 'Low' 'Purview DLP' 'ISO A.8.12 · A.8.16 · NIS2 (b)' `
                "$dlpBeh DLP behavior(s) recorded while AlertInfo shows 0 DLP alerts" `
                "$dlpBeh DLP-Behavior(s) erfasst, während AlertInfo 0 DLP-Alerts zeigt" `
                'Defender XDR built-in alert tuning (October 2026) routes DLP signals into BehaviorInfo, bypassing incident queues and SOAR.' `
                'Das Defender-XDR-Alert-Tuning (Oktober 2026) leitet DLP-Signale in BehaviorInfo statt in Incidents/SOAR um.' `
                'Review Settings > Microsoft Defender XDR > Alert tuning or query BehaviorInfo directly.' `
                'Einstellungen > Microsoft Defender XDR > Alert tuning prüfen oder BehaviorInfo direkt abfragen.'
        }
    }

    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }
    $sorted = @($findings.ToArray() | Sort-Object { if ($rank.ContainsKey($_.severity)) { $rank[$_.severity] } else { 9 } })
    $counts = [ordered]@{ Critical = 0; High = 0; Medium = 0; Low = 0 }
    foreach ($f in $sorted) { if ($counts.Contains($f.severity)) { $counts[$f.severity]++ } }

    [ordered]@{
        generatedAt = [DateTime]::UtcNow.ToString('o')
        checks      = @($checks.ToArray())
        counts      = $counts
        total       = $sorted.Count
        findings    = $sorted
    }
}

function ConvertTo-QuickAuditHtml {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Report,
        [ValidateSet('en', 'de')][string]$Lang = 'en',
        [string]$TenantHint = ''
    )
    $de = ($Lang -eq 'de')
    $enc = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
    $pick = { param($o) if ($de) { [string]$o.de } else { [string]$o.en } }

    $title = if ($de) { 'Gapsio 30-Sekunden-Quick-Audit (Ohne Azure-Deployment)' } else { 'Gapsio 30-Second Quick Audit (Zero Azure Deployment)' }
    $sub = if ($de) {
        'Momentaufnahme aus rein lesenden Microsoft-Graph-Abfragen. Keine Daten wurden gespeichert oder übertragen.'
    } else {
        'Point-in-time snapshot from read-only Microsoft Graph queries. No data was stored or sent outside your machine.'
    }

    $topRows = @($Report.findings | Select-Object -First 5)
    $topHtml = if ($topRows.Count) {
        ($topRows | ForEach-Object {
            $cls = $_.severity.ToLowerInvariant()
            "<article class='card sev-$cls'><div class='card-top'><span class='badge $cls'>$(& $enc $_.severity)</span><span class='meta'>$(& $enc $_.area) · $(& $enc $_.controls)</span></div><h3>$(& $enc (& $pick $_.title))</h3><p>$(& $enc (& $pick $_.detail))</p><p class='fix'><strong>$(if ($de) { 'Empfohlene Maßnahme:' } else { 'Recommended fix:' })</strong> $(& $enc (& $pick $_.fix))</p></article>"
        }) -join "`n"
    } else {
        "<div class='card ok'><p>$(if ($de) { 'Keine offensichtlichen Top-Lücken in den geprüften Bereichen gefunden (übersprungene Checks unten prüfen).' } else { 'No top gaps detected in the executed checks (review skipped checks below).' })</p></div>"
    }

    $allRows = ($Report.findings | ForEach-Object {
        $cls = $_.severity.ToLowerInvariant()
        "<tr><td><span class='badge $cls'>$(& $enc $_.severity)</span></td><td>$(& $enc $_.area)</td><td><strong>$(& $enc (& $pick $_.title))</strong><br><small>$(& $enc (& $pick $_.fix))</small></td><td><code>$(& $enc $_.controls)</code></td></tr>"
    }) -join "`n"

    $chkRows = ($Report.checks | ForEach-Object {
        $stCls = if ($_.status -eq 'ok') { 'ok' } else { 'skip' }
        "<tr><td>$(& $enc $_.area)</td><td><span class='badge $stCls'>$(& $enc $_.status)</span></td><td>$(& $enc $_.note)</td></tr>"
    }) -join "`n"

    $ctaHead = if ($de) { 'Nächste Schritte: Automatisierung &amp; Audit-Nachweise' } else { 'Next Steps: Continuous Verification &amp; Audit Evidence' }
    $ctaText = if ($de) {
        'Dieses Einweg-Skript prüft nur den Momentzustand ohne Geräte-Telemetrie, 400-Tage-Drift, KI-Agent-Inventar oder Risikomanagement.'
    } else {
        'This one-shot script only checks a snapshot – without device-level effective state, 400-day drift history, AI agent inventory, or risk acceptance tracking.'
    }
    $kitUrl = if ($de) { 'https://gapsio.cloud/de/nis2-evidence-kit' } else { 'https://gapsio.cloud/nis2-evidence-kit' }
    $qcUrl = if ($de) { 'https://gapsio.cloud/de/#quick-check' } else { 'https://gapsio.cloud/#quick-check' }

    @"
<!doctype html>
<html lang="$Lang">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>$(& $enc $title)</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; background: #f6f8fa; color: #16181d; line-height: 1.5; }
  .wrap { max-width: 980px; margin: 0 auto; padding: 32px 20px 64px; }
  header { border-bottom: 2px solid #0b6e82; padding-bottom: 16px; margin-bottom: 24px; }
  .brand { font-size: 12px; font-weight: 700; letter-spacing: .06em; color: #0b6e82; text-transform: uppercase; }
  h1 { margin: 6px 0 8px; font-size: 26px; letter-spacing: -.02em; }
  .sub { color: #525866; margin: 0; font-size: 14px; }
  .kpis { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin: 22px 0; }
  .kpi { background: #fff; border: 1px solid #dfe5ec; border-radius: 10px; padding: 14px 16px; }
  .kpi b { display: block; font-size: 28px; line-height: 1.1; }
  .kpi small { color: #525866; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
  h2 { margin: 28px 0 12px; font-size: 18px; }
  .card { background: #fff; border: 1px solid #dfe5ec; border-left: 4px solid #0b6e82; border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; }
  .card.sev-critical { border-left-color: #b42318; }
  .card.sev-high { border-left-color: #c2410c; }
  .card.sev-medium { border-left-color: #b45309; }
  .card.sev-low { border-left-color: #0b6e82; }
  .card-top { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 6px; }
  .card h3 { margin: 0 0 6px; font-size: 16px; }
  .card p { margin: 0 0 6px; font-size: 14px; color: #363b45; }
  .card p.fix { margin: 0; color: #16181d; }
  .meta { font-size: 12px; color: #525866; }
  .badge { display: inline-block; font-size: 11px; font-weight: 700; text-transform: uppercase; padding: 2px 8px; border-radius: 999px; background: #e8eef3; color: #334155; }
  .badge.critical { background: #fee2e2; color: #991b1b; }
  .badge.high { background: #ffedd5; color: #9a3412; }
  .badge.medium { background: #fef3c7; color: #92400e; }
  .badge.low { background: #e0f2fe; color: #075985; }
  .badge.ok { background: #dcfce7; color: #166534; }
  .badge.skip { background: #e5e7eb; color: #4b5563; }
  table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #dfe5ec; border-radius: 8px; overflow: hidden; font-size: 13.5px; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #eef2f6; vertical-align: top; }
  th { background: #f2f5f8; font-size: 12px; text-transform: uppercase; color: #525866; }
  code { background: #f2f5f8; padding: 1px 4px; border-radius: 4px; font-size: 12px; }
  .cta { margin-top: 32px; background: #0b6e82; color: #fff; border-radius: 12px; padding: 22px 24px; }
  .cta h2 { margin: 0 0 8px; color: #fff; }
  .cta p { margin: 0 0 14px; color: #e2f5f8; font-size: 14.5px; }
  .btns { display: flex; flex-wrap: wrap; gap: 10px; }
  .btn { display: inline-block; padding: 9px 15px; border-radius: 8px; text-decoration: none; font-weight: 600; font-size: 13.5px; background: #fff; color: #0b6e82; }
  .btn.alt { background: rgba(255,255,255,.16); color: #fff; border: 1px solid rgba(255,255,255,.35); }
  @media (max-width: 680px) { .kpis { grid-template-columns: repeat(2, 1fr); } }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">Gapsio Quick Audit · $(& $enc $Report.generatedAt)$(if ($TenantHint) { " · $(& $enc $TenantHint)" })</div>
    <h1>$(& $enc $title)</h1>
    <p class="sub">$(& $enc $sub)</p>
  </header>
  <section class="kpis">
    <div class="kpi"><b>$($Report.counts.Critical)</b><small>Critical</small></div>
    <div class="kpi"><b>$($Report.counts.High)</b><small>High</small></div>
    <div class="kpi"><b>$($Report.counts.Medium)</b><small>Medium</small></div>
    <div class="kpi"><b>$($Report.counts.Low)</b><small>Low</small></div>
  </section>
  <h2>$(if ($de) { 'Top-5-Handlungsempfehlungen' } else { 'Top 5 Priority Actions' })</h2>
  $topHtml
  <h2>$(if ($de) { 'Alle Befunde' } else { 'All Findings' }) ($($Report.total))</h2>
  <table><thead><tr><th>Severity</th><th>Area</th><th>$(if ($de) { 'Befund &amp; Maßnahme' } else { 'Finding &amp; Fix' })</th><th>Controls</th></tr></thead><tbody>$allRows</tbody></table>
  <h2>$(if ($de) { 'Geprüfte Bereiche' } else { 'Executed Checks' })</h2>
  <table><thead><tr><th>Area</th><th>Status</th><th>Detail</th></tr></thead><tbody>$chkRows</tbody></table>
  <section class="cta">
    <h2>$ctaHead</h2>
    <p>$ctaText</p>
    <div class="btns">
      <a class="btn" href="https://gapsio.cloud/docs/getting-started/">$(if ($de) { 'Gapsio dauerhaft deployen (MIT)' } else { 'Deploy Gapsio continuously (MIT)' })</a>
      <a class="btn alt" href="https://gapsio.cloud/docs/demo/">$(if ($de) { 'Live-Demo ansehen' } else { 'Try live portal demo' })</a>
      <a class="btn alt" href="$kitUrl">$(if ($de) { 'NIS2 / BSIG § 30 Kit (199 €)' } else { 'NIS2 / BSIG § 30 Kit (€199)' })</a>
      <a class="btn alt" href="$qcUrl">$(if ($de) { 'Security Quick-Check (1.990 €)' } else { 'Security Quick-Check (€1,990)' })</a>
    </div>
  </section>
</div>
</body>
</html>
"@
}

if (-not $NoRun) {
    $ErrorActionPreference = 'Stop'
    if (-not $AccessToken) {
        $azOut = & az account get-access-token --resource https://graph.microsoft.com --query accessToken -o tsv 2>&1
        if ($LASTEXITCODE -ne 0 -or -not $azOut) {
            throw "Could not acquire Microsoft Graph token via Azure CLI. Run 'az login' first (or pass -AccessToken)."
        }
        $AccessToken = ($azOut | Out-String).Trim()
    }

    $tenantHint = ''
    try {
        $org = Invoke-QuickGraph -Path 'organization?$select=id,displayName' -Token $AccessToken
        $orgVals = @(Get-QuickAuditProp $org.data 'value' @())
        if ($org.ok -and $orgVals.Count -gt 0) {
            $tenantHint = [string](Get-QuickAuditProp $orgVals[0] 'displayName' '')
        }
    } catch { }

    Write-Host 'Collecting Intune Defender/ASR policies ...' -ForegroundColor Cyan
    $polRes = Get-QuickGraphAll -Path "deviceManagement/configurationPolicies?`$expand=settings" -Token $AccessToken -Beta -MaxPages 5
    $policies = if ($polRes.ok) { $polRes.items } else { $null }

    Write-Host 'Collecting Conditional Access policies ...' -ForegroundColor Cyan
    $caRes = Get-QuickGraphAll -Path 'identity/conditionalAccess/policies' -Token $AccessToken -MaxPages 5
    $caPolicies = if ($caRes.ok) { $caRes.items } else { $null }

    Write-Host 'Collecting privileged Entra role assignments ...' -ForegroundColor Cyan
    $gaRes = Get-QuickGraphAll -Path "roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '62e90394-69f5-4237-9190-012177145e10'" -Token $AccessToken -MaxPages 3
    $saRes = Get-QuickGraphAll -Path "roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '194ae4cb-b126-40b2-bd5b-6091b380977d'" -Token $AccessToken -MaxPages 3
    $gaAssign = if ($gaRes.ok) { $gaRes.items } else { $null }
    $saAssign = if ($saRes.ok) { $saRes.items } else { $null }

    Write-Host 'Collecting optional Advanced Hunting snapshot ...' -ForegroundColor Cyan
    $huntingData = $null
    $hTest = Invoke-QuickGraph -Method POST -Path 'security/runHuntingQuery' -Token $AccessToken -Body @{
        Query = @'
DeviceTvmInfoGathering
| summarize arg_max(Timestamp, *) by DeviceId
| summarize tamperOff = countif(tostring(AdditionalFields) has '"TamperProtection":false' or tostring(AdditionalFields) has '"TamperProtection":"Off"'),
            passiveMode = countif(tostring(AdditionalFields) has 'Passive')
'@
    }
    if ($hTest.ok) {
        $row = @(Get-QuickAuditProp $hTest.data 'results' @()) | Select-Object -First 1
        $huntingData = [ordered]@{
            tamperOff         = [int](Get-QuickAuditProp $row 'tamperOff' 0)
            passiveMode       = [int](Get-QuickAuditProp $row 'passiveMode' 0)
            clickFixOutdated  = 0
            mdoThreatsInInbox = 0
            dlpBehaviors      = 0
            dlpAlerts         = 0
        }
        $hClick = Invoke-QuickGraph -Method POST -Path 'security/runHuntingQuery' -Token $AccessToken -Body @{
            Query = 'DeviceInfo | where Timestamp > ago(14d) | summarize arg_max(Timestamp, OSPlatform, ClientVersion) by DeviceId | where OSPlatform startswith "Windows" and isnotempty(ClientVersion) and ClientVersion < "4.18.2608" | summarize n = count()'
        }
        if ($hClick.ok) { $huntingData.clickFixOutdated = [int](Get-QuickAuditProp (@(Get-QuickAuditProp $hClick.data 'results' @()) | Select-Object -First 1) 'n' 0) }
        $hMdo = Invoke-QuickGraph -Method POST -Path 'security/runHuntingQuery' -Token $AccessToken -Body @{
            Query = 'EmailEvents | where Timestamp > ago(30d) | where EmailDirection == "Inbound" and (ThreatTypes has "Phish" or ThreatTypes has "Malware") and tolower(LatestDeliveryLocation) startswith "inbox" | summarize n = count()'
        }
        if ($hMdo.ok) { $huntingData.mdoThreatsInInbox = [int](Get-QuickAuditProp (@(Get-QuickAuditProp $hMdo.data 'results' @()) | Select-Object -First 1) 'n' 0) }
        $hBeh = Invoke-QuickGraph -Method POST -Path 'security/runHuntingQuery' -Token $AccessToken -Body @{
            Query = 'BehaviorInfo | where Timestamp > ago(30d) | where ServiceSource has "Data Loss Prevention" or Categories has "Dlp" | summarize n = dcount(BehaviorId)'
        }
        $hAl = Invoke-QuickGraph -Method POST -Path 'security/runHuntingQuery' -Token $AccessToken -Body @{
            Query = 'AlertInfo | where Timestamp > ago(30d) | where ServiceSource has "Data Loss Prevention" or Category =~ "DataLossPrevention" | summarize n = dcount(AlertId)'
        }
        if ($hBeh.ok) { $huntingData.dlpBehaviors = [int](Get-QuickAuditProp (@(Get-QuickAuditProp $hBeh.data 'results' @()) | Select-Object -First 1) 'n' 0) }
        if ($hAl.ok) { $huntingData.dlpAlerts = [int](Get-QuickAuditProp (@(Get-QuickAuditProp $hAl.data 'results' @()) | Select-Object -First 1) 'n' 0) }
    }

    $report = Get-QuickAuditFindings -Policies $policies -CaPolicies $caPolicies -GlobalAdminAssignments $gaAssign -SecurityAdminAssignments $saAssign -Hunting $huntingData
    $html = ConvertTo-QuickAuditHtml -Report $report -Lang $Lang -TenantHint $tenantHint

    if (-not $OutFile) {
        $OutFile = Join-Path (Get-Location) "gapsio-quick-audit-$([DateTime]::UtcNow.ToString('yyyyMMdd-HHmm')).html"
    }
    Set-Content -LiteralPath $OutFile -Value $html -Encoding utf8
    Write-Host ("Done: {0} finding(s) (Critical: {1}, High: {2}, Medium: {3}, Low: {4})." -f $report.total, $report.counts.Critical, $report.counts.High, $report.counts.Medium, $report.counts.Low) -ForegroundColor Green
    Write-Host "Report saved: $OutFile" -ForegroundColor Green
    if ($OpenReport) {
        if ($IsMacOS) { & open $OutFile }
        elseif ($IsWindows) { Start-Process $OutFile }
        elseif ($IsLinux) { & xdg-open $OutFile }
    }
}
