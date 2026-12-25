param($Timer)
Import-Module Gapsio
# The change digest (message center posts about security products) is optional – only run when enabled in GAPSIO_MODULES.
if (-not (Test-GapsioModuleEnabled -Name 'digest')) { Write-Information 'Module digest is not enabled – skipped.' -InformationAction Continue; return }
# MSP fleet: queue the same run for every customer tenant in GAPSIO_TENANTS (each runs in its own execution)
try { $n = Start-GapsioFleetRuns -Module 'digest'; if ($n) { Write-Information "Queued $n customer tenant run(s) for digest." -InformationAction Continue } } catch { Write-Warning "Customer tenant runs could not be queued: $($_.Exception.Message)" }
Invoke-GapsioDigestCollection | Out-Null
