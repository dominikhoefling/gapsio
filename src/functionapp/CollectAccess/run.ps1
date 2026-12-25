param($Timer)
Import-Module Gapsio
# The "access" module (PIM, roles, access packages) is optional – only run when enabled in GAPSIO_MODULES.
if (-not (Test-GapsioModuleEnabled -Name 'access')) { Write-Information 'Module access is not enabled – skipped.' -InformationAction Continue; return }
# MSP fleet: queue the same run for every customer tenant in GAPSIO_TENANTS (each runs in its own execution)
try { $n = Start-GapsioFleetRuns -Module 'access'; if ($n) { Write-Information "Queued $n customer tenant run(s) for access." -InformationAction Continue } } catch { Write-Warning "Customer tenant runs could not be queued: $($_.Exception.Message)" }
Invoke-GapsioAccessCollection | Out-Null
