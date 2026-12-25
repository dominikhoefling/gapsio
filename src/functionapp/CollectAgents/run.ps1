param($Timer)
Import-Module Gapsio
if (-not (Test-GapsioModuleEnabled -Name 'agents')) { Write-Information 'Module agents is not enabled – skipped.' -InformationAction Continue; return }
# MSP fleet: queue the same run for every customer tenant in GAPSIO_TENANTS (each runs in its own execution)
try { $n = Start-GapsioFleetRuns -Module 'agents'; if ($n) { Write-Information "Queued $n customer tenant run(s) for agents." -InformationAction Continue } } catch { Write-Warning "Customer tenant runs could not be queued: $($_.Exception.Message)" }
Invoke-GapsioAgentsCollection | Out-Null
