param($Timer)
Import-Module Gapsio
# Weekly management summary to a webhook. Off unless GAPSIO_REPORT_WEBHOOK is set; sent at most once within 20 hours.
Set-GapsioTenantContext -TenantId $null | Out-Null
$r = Send-GapsioReport -Trigger 'schedule'
Write-Information "Weekly report: $($r.result)" -InformationAction Continue
# MSP fleet: one report per customer tenant of GAPSIO_TENANTS to the same webhook, the tenant name in the title.
# Each tenant has its own state (tenants/<id>/), so the 20-hour lock applies per tenant.
if ($r.result -in 'disabled', 'invalid' -or -not [Environment]::GetEnvironmentVariable('GAPSIO_DATA_APP_ID')) { return }
foreach ($t in @(Get-GapsioTenants)) {
    # The worker reuses the runspace: the tenant context must not leak into the next execution
    try {
        Set-GapsioTenantContext -TenantId $t.id | Out-Null
        $tr = Send-GapsioReport -Trigger 'schedule'
        Write-Information "Weekly report for $($t.name): $($tr.result)" -InformationAction Continue
    }
    catch { Write-Warning "Weekly report for $($t.name) failed: $($_.Exception.Message)" }
    finally { Set-GapsioTenantContext -TenantId $null | Out-Null }
}
