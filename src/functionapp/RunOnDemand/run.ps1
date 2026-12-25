# Run triggered manually ("Collect now" in the portal) or queued for a customer tenant by a timer (MSP fleet).
# Message: {"module":"endpoint|agents|access|licensing|officepreview|purviewpreview|digest|tenant|all","tenant":"<optional tenant ID from GAPSIO_TENANTS>"}
param($QueueItem, $TriggerMetadata)
Import-Module Gapsio

$module = 'all'
$tenant = $null
try {
    $msg = if ($QueueItem -is [string]) { $QueueItem | ConvertFrom-Json } else { $QueueItem }
    $m = if ($msg -is [System.Collections.IDictionary]) { $msg['module'] } else { $msg.module }
    if ($m -in 'endpoint', 'agents', 'access', 'licensing', 'officepreview', 'purviewpreview', 'digest', 'tenant', 'all') { $module = $m }
    $tenant = [string]$(if ($msg -is [System.Collections.IDictionary]) { $msg['tenant'] } else { $msg.tenant })
}
catch { Write-Warning "Unreadable message, running all modules: $($_.Exception.Message)" }

# The worker reuses the PowerShell runspace: the tenant context must not leak into the next execution.
try {
    try { $ctx = Set-GapsioTenantContext -TenantId $tenant }
    catch { Write-Warning "Run for tenant '$tenant' skipped: $($_.Exception.Message)"; return }
    Write-Information "Manual run: $module$(if ($ctx) { " for tenant $($ctx.name) ($($ctx.id))" })" -InformationAction Continue
    Invoke-GapsioCollection -Module $module | Out-Null
}
finally { Set-GapsioTenantContext -TenantId $null | Out-Null }
