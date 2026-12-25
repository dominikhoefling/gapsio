param($Timer)
Import-Module Gapsio
# Through Invoke-GapsioCollection like a manual run: it skips the module when it is not enabled in GAPSIO_MODULES and,
# after the endpoint run, does the daily update check and refreshes the assistant's knowledge index.
if (-not (Test-GapsioModuleEnabled -Name 'endpoint')) { Write-Information 'Module endpoint is not enabled – skipped.' -InformationAction Continue; return }
# MSP fleet: queue the same run for every customer tenant in GAPSIO_TENANTS (each runs in its own execution)
try { $n = Start-GapsioFleetRuns -Module 'endpoint'; if ($n) { Write-Information "Queued $n customer tenant run(s) for endpoint." -InformationAction Continue } } catch { Write-Warning "Customer tenant runs could not be queued: $($_.Exception.Message)" }
Invoke-GapsioCollection -Module 'endpoint' | Out-Null
