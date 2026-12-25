param($Timer)
Import-Module Gapsio
# The tenant baseline (Entra ID checks from CIS/CISA SCuBA, Microsoft Secure Score) is optional – only run when enabled in GAPSIO_MODULES.
if (-not (Test-GapsioModuleEnabled -Name 'tenant')) { Write-Information 'Module tenant is not enabled – skipped.' -InformationAction Continue; return }
# MSP fleet: queue the same run for every customer tenant in GAPSIO_TENANTS (each runs in its own execution)
try { $n = Start-GapsioFleetRuns -Module 'tenant'; if ($n) { Write-Information "Queued $n customer tenant run(s) for tenant." -InformationAction Continue } } catch { Write-Warning "Customer tenant runs could not be queued: $($_.Exception.Message)" }
Invoke-GapsioTenantCollection | Out-Null
