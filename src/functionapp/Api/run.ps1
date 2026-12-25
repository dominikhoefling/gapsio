using namespace System.Net
# Gapsio API (portal only). Authentication via App Service Authentication (Entra ID).
# Administrators = app role "Gapsio.Admin" in the portal app registration.
param($Request, $TriggerMetadata)
Import-Module Gapsio

function Send-Response {
    param([int]$Status, $Body, [switch]$RawJson, [switch]$AsArray)
    $text = if ($RawJson) { [string]$Body } elseif ($AsArray) { ConvertTo-Json -InputObject @($(if ($null -eq $Body) { @() } else { @($Body) })) -Depth 32 -Compress } elseif ($Body -is [string]) { ConvertTo-Json -InputObject @{ message = $Body } -Compress } else { ConvertTo-Json -InputObject $Body -Depth 32 -Compress }
    Push-OutputBinding -Name Response -Value ([HttpResponseContext]@{
            StatusCode = [HttpStatusCode]$Status
            Body        = $text
            ContentType = 'application/json; charset=utf-8'
            Headers     = @{
                'Cache-Control'          = 'no-store'
                'X-Content-Type-Options' = 'nosniff'
                'Strict-Transport-Security' = 'max-age=31536000'
                'Permissions-Policy'     = 'geolocation=(), camera=(), microphone=()'
                'Cross-Origin-Resource-Policy' = 'same-origin'
            }
        })
}

function Test-GapsioCsrf {
    # State-changing calls: POST only, and a custom header that cross-site forms cannot set.
    if ($method -ne 'POST') { Send-Response -Status 405 -Body 'POST only.'; return $false }
    $csrf = $null; foreach ($k in @($Request.Headers.Keys)) { if ($k -ieq 'x-gapsio') { $csrf = $Request.Headers[$k] } }
    if ($csrf -ne '1') { Send-Response -Status 400 -Body 'Header X-Gapsio is missing.'; return $false }
    $true
}
function Get-GapsioRequestJson {
    $b = $Request.Body
    if ($b -is [string]) { if ($b.Length -gt 20000) { throw [System.ArgumentException]::new('Request too large.') }; try { return ($b | ConvertFrom-Json) } catch { throw [System.ArgumentException]::new('Invalid JSON.') } }
    if ($null -eq $b) { throw [System.ArgumentException]::new('Request body missing.') }
    $b
}

$principal = Get-GapsioPrincipal -Request $Request
if (-not $principal.ok) { Send-Response -Status $principal.status -Body $principal.message; return }

$route = ([string]$Request.Params.segments).Trim('/').ToLowerInvariant()
$method = ([string]$Request.Method).ToUpperInvariant()
$adminRoutes = @('endpoint', 'devices', 'device', 'coverage', 'vulnerabilities', 'agents', 'access', 'licensing', 'officepreview', 'purviewpreview', 'digest', 'assistant', 'changes', 'runs', 'baseline', 'controls', 'run', 'acceptances', 'acceptances/revoke', 'acceptances/log', 'assignments', 'assignments/clear', 'directory/search', 'license', 'report', 'report/send', 'tenant', 'fleet')
if ($route -in $adminRoutes -and -not $principal.isAdmin) {
    Send-Response -Status 403 -Body 'This view requires the Gapsio.Admin role.'
    return
}
# MSP fleet: administrators can open a customer tenant of GAPSIO_TENANTS (header X-Gapsio-Tenant). The context is
# reset first and in the finally block below: the worker reuses the runspace for later timer and queue executions.
Set-GapsioTenantContext -TenantId $null | Out-Null
try {
$tenantReq = $null; foreach ($k in @($Request.Headers.Keys)) { if ($k -ieq 'x-gapsio-tenant') { $tenantReq = ([string]$Request.Headers[$k]).Trim() } }
if (-not $tenantReq) { $tenantReq = ([string]$Request.Query.tenant).Trim() }
# Personal views and the people picker always belong to the home tenant (the signed-in staff live there)
if ($tenantReq -and $principal.isAdmin -and $route -notin 'access/me', 'directory/search', 'fleet') {
    try { Set-GapsioTenantContext -TenantId $tenantReq | Out-Null }
    catch {
        # 'me' falls back to the home tenant, so a portal with a stale selection can recover
        if ($route -ne 'me') { Send-Response -Status 400 -Body $_.Exception.Message; return }
    }
}
$modules = Get-GapsioModules
$routeModule = switch -Regex ($route) { '^endpoint$|^baseline$|^devices?$|^coverage$|^vulnerabilities$' { 'endpoint' } '^agents$' { 'agents' } '^access(/me)?$' { 'access' } '^licensing$' { 'licensing' } '^officepreview$' { 'officepreview' } '^purviewpreview$' { 'purviewpreview' } '^digest$' { 'digest' } '^tenant$' { 'tenant' } default { $null } }
if ($routeModule -and $modules -notcontains $routeModule) {
    Send-Response -Status 404 -Body "The module '$routeModule' is not enabled in this installation."
    return
}

# Community edition (no valid licence): lists are cut to the first rows on the server, everything else is masked.
$tier = Get-GapsioLicenseTier
$community = $tier -eq 'Community'
function Send-Snapshot {
    # -Fallback: an earlier file name of the same snapshot (read only when $Name does not exist yet)
    param([string]$Name, [string]$Fallback)
    if ($community) {
        $s = Get-GapsioBlob -Container 'state' -Name $Name
        if (-not $s -and $Fallback) { $s = Get-GapsioBlob -Container 'state' -Name $Fallback }
        if ($s) { Send-Response -Status 200 -Body (Protect-GapsioCommunity -Snapshot $s) } else { Send-Response -Status 404 -Body 'No data yet. Start a run.' }
        return
    }
    $t = Get-GapsioBlobText -Container 'state' -Name $Name
    if (-not $t -and $Fallback) { $t = Get-GapsioBlobText -Container 'state' -Name $Fallback }
    if ($t) { Send-Response -Status 200 -Body $t -RawJson } else { Send-Response -Status 404 -Body 'No data yet. Start a run.' }
}

try {
    switch ($route) {
        'me' {
            Send-Response -Status 200 -Body ([ordered]@{
                    oid = $principal.oid; upn = $principal.upn; displayName = $principal.displayName
                    isAdmin = $principal.isAdmin; roles = $principal.roles; modules = @($modules)
                    tier = $tier; communityRows = $(if ($community) { Get-GapsioCommunityRows } else { $null })
                    features = @(@('hunting', 'indicators', 'coverage', 'inventory', 'response', 'detections', 'audit') | Where-Object { Test-GapsioFeature -Name $_ })
                    tenantId = Get-GapsioSetting -Name 'GAPSIO_TENANT_ID'; version = (Get-GapsioVersion)
                    # MSP fleet: the tenants an administrator can switch between (home tenant first)
                    tenants = @(if ($principal.isAdmin -and @(Get-GapsioTenants).Count) { [ordered]@{ id = Get-GapsioHomeTenantId; name = [Environment]::GetEnvironmentVariable('GAPSIO_TENANT_NAME'); home = $true }; Get-GapsioTenants | ForEach-Object { [ordered]@{ id = $_.id; name = $_.name; home = $false } } })
                    # The assistant summarises the whole tenant and cannot be cut to the first rows: Enterprise only
                    assistant = $(if ($principal.isAdmin -and -not $community) { [bool](Test-GapsioAssistant) } else { $false })
                    assistantNeedsLicense = [bool]($principal.isAdmin -and $community -and (Test-GapsioAssistant))
                    update = $(if ($principal.isAdmin) { try { Get-GapsioBlob -Container 'state' -Name 'release.json' } catch { $null } })
                    license = $(if ($principal.isAdmin) { try { $l = Get-GapsioLicense; [ordered]@{ status = $l.status; plan = $l.plan; customer = $l.customer; expires = $l.expires; daysLeft = $l.daysLeft } } catch { $null } })
                })
        }
        'endpoint' { Send-Snapshot -Name 'endpoint-latest.json' }
        { $_ -in 'devices', 'coverage', 'vulnerabilities' } {
            # Paged collections: ?page=N returns one stored page as-is; devices additionally support server-side search.
            $pageQ = [string]$Request.Query.page
            # A request with a search or list parameter (the portal's server-side list always sends size) is a search; a bare
            # ?page=N (loading the stored pages) is not. Parenthesised on purpose: -and binds tighter than the pipeline.
            $isSearch = $route -eq 'devices' -and @(@('q', 'os', 'group', 'issues', 'chart', 'asrBelow', 'size') | Where-Object { $null -ne $Request.Query.$_ }).Count -gt 0
            if ($pageQ -match '^\d+$' -and -not $isSearch) {
                if ($community) {
                    $items = @(Get-GapsioPage -Module 'endpoint' -Name $route -Page ([int]$pageQ))
                    Send-Response -Status 200 -Body (Protect-GapsioCommunityList -Items $items -Offset ([int]$pageQ * (Get-GapsioPageSize))) -AsArray; return
                }
                $t = Get-GapsioPage -Module 'endpoint' -Name $route -Page ([int]$pageQ) -Raw
                Send-Response -Status 200 -Body ($(if ($t) { $t } else { '[]' })) -RawJson; return
            }
            if ($route -ne 'devices') { Send-Response -Status 400 -Body 'Parameter page is required.'; return }
            $size = 200; if ([string]$Request.Query.size -match '^\d{1,4}$') { $size = [Math]::Min(1000, [Math]::Max(1, [int]$Request.Query.size)) }
            $pg = 0; if ($pageQ -match '^\d+$') { $pg = [int]$pageQ }
            $res = Search-GapsioDevices -Query ([string]$Request.Query.q) -Os ([string]$Request.Query.os) -Group ([string]$Request.Query.group) -IssuesOnly:([string]$Request.Query.issues -eq '1') `
                -Chart ([string]$Request.Query.chart) -AsrBelow:([string]$Request.Query.asrBelow -eq '1') -Page $pg -Size $size
            if ($community) { $res.rows = @(Protect-GapsioCommunityDevices -Items @($res.rows) -Allowed (Get-GapsioCommunityDeviceIds)); $res.tier = 'Community'; $res.communityRows = Get-GapsioCommunityRows }
            Send-Response -Status 200 -Body $res
        }
        'device' {
            $id = [string]$Request.Query.id
            if (-not $id) { Send-Response -Status 400 -Body 'Parameter id is required.'; return }
            $d = Get-GapsioDevice -DeviceId $id
            if (-not $d) { Send-Response -Status 404 -Body 'Device not found.'; return }
            if ($community -and -not (Get-GapsioCommunityDeviceIds).ContainsKey([string]$d.deviceId)) { $d = Hide-GapsioItem $d }
            Send-Response -Status 200 -Body ([ordered]@{ device = $d })
        }
        'agents' { Send-Snapshot -Name 'agents-latest.json' }
        'access' { Send-Snapshot -Name 'access-latest.json' }
        'licensing' { Send-Snapshot -Name 'licensing-latest.json' }
        # The office module wrote office-preview-latest.json before it got a change history; read that until the next run
        'officepreview' { Send-Snapshot -Name 'officepreview-latest.json' -Fallback 'office-preview-latest.json' }
        'purviewpreview' { Send-Snapshot -Name 'purview-preview-latest.json' }
        'digest' { Send-Snapshot -Name 'digest-latest.json' }
        'tenant' { Send-Snapshot -Name 'tenant-latest.json' }
        'assistant' {
            # Optional chat helper (GAPSIO_ASSISTANT). Admins only; POST with the CSRF header; the model sees a server-built summary only.
            if (-not (Test-GapsioAssistant)) { Send-Response -Status 404 -Body 'The assistant is not enabled in this installation.'; return }
            if ($community) { Send-Response -Status 403 -Body 'The assistant is part of Gapsio Enterprise. Enter a licence key under Settings › Licence.'; return }
            if (-not (Test-GapsioCsrf)) { return }
            try {
                $q = Get-GapsioRequestJson
                $res = Invoke-GapsioAssistant -Question ([string]$q.question) -History @($q.history) -Lang ([string]$q.lang) -User $principal.upn
                Send-Response -Status 200 -Body $res
            }
            catch [System.ArgumentException] { Send-Response -Status 400 -Body $_.Exception.Message }
            catch { Write-Error $_ -ErrorAction Continue; Send-Response -Status 502 -Body ([string]$_.Exception.Message) }
        }
        'access/me' {
            $snap = Get-GapsioBlob -Container 'state' -Name 'access-latest.json'
            if (-not $snap) { Send-Response -Status 404 -Body 'No data yet.'; return }
            $mine = @($snap.entitlements | Where-Object { $_.principalId -eq $principal.oid })
            $userType = 'Member'
            try { $u = Invoke-GapsioGraph -Path "users/$($principal.oid)?`$select=userType"; if ($u.userType) { $userType = [string]$u.userType } } catch { }
            $aud = @($snap.audiences | Where-Object {
                    switch ($_.audience) {
                        'allDirectoryUsers' { $true }
                        'allMemberUsers' { $userType -eq 'Member' }
                        'allExternalUsers' { $userType -eq 'Guest' }
                        'allConfiguredConnectedOrganizationUsers' { $userType -eq 'Guest' }
                        default { $false }
                    }
                })
            Send-Response -Status 200 -Body ([ordered]@{
                    generatedAt = $snap.generatedAt; tenantId = $snap.tenantId; userType = $userType
                    entitlements = $mine; audiences = $aud
                })
        }
        'changes' {
            $m = ([string]$Request.Query.module).ToLowerInvariant()
            if ($m -notin $modules) { Send-Response -Status 400 -Body "Parameter module must be one of the enabled modules: $($modules -join ', ')."; return }
            if ($community) { Send-Response -Status 200 -Body (Protect-GapsioCommunityList -Items @(Get-GapsioBlob -Container 'state' -Name "$m-changes.json")) -AsArray; return }
            $t = Get-GapsioBlobText -Container 'state' -Name "$m-changes.json"
            Send-Response -Status 200 -Body ($(if ($t) { $t } else { '[]' })) -RawJson
        }
        'runs' {
            $t = Get-GapsioBlobText -Container 'state' -Name 'runs.json'
            Send-Response -Status 200 -Body ($(if ($t) { $t } else { '[]' })) -RawJson
        }
        'baseline' {
            Send-Response -Status 200 -Body (Get-GapsioBaseline)
        }
        'controls' {
            Send-Response -Status 200 -Body (Get-GapsioControlMapping)
        }
        'acceptances' {
            if ($method -eq 'GET') {
                $list = @(Get-GapsioAcceptances -Strict | ForEach-Object { $_ | Add-Member -NotePropertyName active -NotePropertyValue (Test-GapsioAcceptanceActive $_) -Force -PassThru })
                Send-Response -Status 200 -Body ([ordered]@{ acceptances = $list })
                return
            }
            if (-not (Test-GapsioCsrf)) { return }
            try { $e = Set-GapsioAcceptance -Data (Get-GapsioRequestJson) -By $principal.upn; Send-Response -Status 200 -Body ([ordered]@{ acceptance = $e }) }
            catch [System.ArgumentException] { Send-Response -Status 400 -Body $_.Exception.Message }
        }
        'acceptances/revoke' {
            if (-not (Test-GapsioCsrf)) { return }
            try { $e = Set-GapsioAcceptance -Data (Get-GapsioRequestJson) -By $principal.upn -Revoke; Send-Response -Status 200 -Body ([ordered]@{ acceptance = $e }) }
            catch [System.ArgumentException] { Send-Response -Status 400 -Body $_.Exception.Message }
        }
        'license' {
            if ($method -eq 'GET') { Send-Response -Status 200 -Body (Get-GapsioLicense); return }
            if (-not (Test-GapsioCsrf)) { return }
            try { Send-Response -Status 200 -Body (Set-GapsioLicense -Data (Get-GapsioRequestJson) -By $principal.upn) }
            catch [System.ArgumentException] { Send-Response -Status 400 -Body $_.Exception.Message }
        }
        'acceptances/log' {
            $t = Get-GapsioBlobText -Container 'state' -Name 'acceptances-log.json'
            Send-Response -Status 200 -Body ($(if ($t) { $t } else { '[]' })) -RawJson
        }
        'assignments' {
            if ($method -eq 'GET') { Send-Response -Status 200 -Body ([ordered]@{ assignments = @(Get-GapsioAssignments -Strict) }); return }
            if (-not (Test-GapsioCsrf)) { return }
            try { $e = Set-GapsioAssignment -Data (Get-GapsioRequestJson) -By $principal.upn; Send-Response -Status 200 -Body ([ordered]@{ assignment = $e }) }
            catch [System.ArgumentException] { Send-Response -Status 400 -Body $_.Exception.Message }
        }
        'assignments/clear' {
            if (-not (Test-GapsioCsrf)) { return }
            try { $e = Set-GapsioAssignment -Data (Get-GapsioRequestJson) -By $principal.upn -Clear; Send-Response -Status 200 -Body ([ordered]@{ assignment = $e }) }
            catch [System.ArgumentException] { Send-Response -Status 400 -Body $_.Exception.Message }
        }
        'fleet' {
            # MSP overview across the home tenant and the customer tenants of GAPSIO_TENANTS (counts only, no tenant data)
            Send-Response -Status 200 -Body (Get-GapsioFleetStatus)
        }
        'directory/search' {
            # People picker: users, groups and distribution lists for assignments (read-only, admins only).
            Send-Response -Status 200 -Body (Search-GapsioDirectory -Query ([string]$Request.Query.q))
        }
        'run' {
            if (-not (Test-GapsioCsrf)) { return }
            $m = ([string]$Request.Query.module).ToLowerInvariant()
            if ($m -notin @($modules) + @('all')) { $m = 'all' }
            # Debounce: a second click within two minutes (double click, retry after a slow response) must not queue a second run.
            # ?fleet=1 (MSP overview): the home tenant plus every customer tenant that has the module
            $fleet = [string]$Request.Query.fleet -eq '1' -and -not (Get-GapsioTenantContext) -and @(Get-GapsioTenants).Count
            $marker = "run-requested-$m$(if ($fleet) { '-fleet' }).json"
            $prev = $null; try { $prev = Get-GapsioBlob -Container 'state' -Name $marker } catch { $prev = $null }
            $prevAt = $null; if ($prev -and $prev.at) { try { $prevAt = ConvertTo-GapsioUtc $prev.at } catch { $prevAt = $null } }
            if ($prevAt -and $prevAt -gt [DateTime]::UtcNow.AddMinutes(-2)) {
                Send-Response -Status 202 -Body ([ordered]@{ message = "Run for '$m' is already queued. Results appear within a few minutes."; module = $m; queued = $false })
                return
            }
            $ctx = Get-GapsioTenantContext
            $msg = ConvertTo-Json -Compress -InputObject @{ module = $m; tenant = $(if ($ctx) { $ctx.id } else { $null }); requestedBy = $principal.upn; at = [DateTime]::UtcNow.ToString('o') }
            Add-GapsioQueueMessage -Text $msg
            $tenantRuns = if ($fleet) { Start-GapsioFleetRuns -Module $m -RequestedBy $principal.upn } else { 0 }
            try { Set-GapsioBlob -Container 'state' -Name $marker -Object @{ at = [DateTime]::UtcNow.ToString('o'); by = $principal.upn } } catch { Write-Warning "Run marker could not be written: $($_.Exception.Message)" }
            Send-Response -Status 202 -Body ([ordered]@{ message = "Run for '$m' started. Results appear within a few minutes."; module = $m; queued = $true; tenants = 1 + $tenantRuns })
        }
        'report' {
            # Weekly report: settings, last result and a preview built from the current state (never the webhook URL)
            $lang = ([string]$Request.Query.lang).ToLowerInvariant()
            Send-Response -Status 200 -Body ([ordered]@{ status = (Get-GapsioReportStatus); preview = (Get-GapsioReportData -Lang $lang) })
        }
        'report/send' {
            if (-not (Test-GapsioCsrf)) { return }
            $st = Get-GapsioReportStatus
            if (-not $st.configured) { Send-Response -Status 400 -Body 'The weekly report is off: set the app setting GAPSIO_REPORT_WEBHOOK.'; return }
            # Debounce like 'run': a second click within two minutes must not post the report twice
            $marker = 'report-requested.json'
            $prev = $null; try { $prev = Get-GapsioBlob -Container 'state' -Name $marker } catch { $prev = $null }
            $prevAt = $null; if ($prev -and $prev.at) { try { $prevAt = ConvertTo-GapsioUtc $prev.at } catch { $prevAt = $null } }
            if ($prevAt -and $prevAt -gt [DateTime]::UtcNow.AddMinutes(-2)) {
                Send-Response -Status 429 -Body ([ordered]@{ message = 'A test report was sent less than two minutes ago. Try again later.'; result = 'debounced' })
                return
            }
            try { Set-GapsioBlob -Container 'state' -Name $marker -Object @{ at = [DateTime]::UtcNow.ToString('o'); by = $principal.upn } } catch { Write-Warning "Report marker could not be written: $($_.Exception.Message)" }
            $r = Send-GapsioReport -Force -Trigger 'test' -By $principal.upn -Lang ([string]$Request.Query.lang)
            $code = switch ($r.result) { 'sent' { 200 } 'invalid' { 400 } default { 502 } }
            Send-Response -Status $code -Body ([ordered]@{ message = $(if ($r.result -eq 'sent') { 'Test report sent.' } elseif ($r.error) { "Webhook failed: $($r.error)" } else { [string]$r.message }); result = $r.result; at = $r.at; bytes = $r.bytes })
        }
        default { Send-Response -Status 404 -Body 'Unknown endpoint.' }
    }
}
catch {
    Write-Error $_ -ErrorAction Continue
    Send-Response -Status 500 -Body 'Internal error. Details are in the Function App''s Application Insights log.'
}
}
finally { Set-GapsioTenantContext -TenantId $null | Out-Null }
