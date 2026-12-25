param($Timer)
Import-Module Gapsio
if (-not (Test-GapsioModuleEnabled -Name 'purviewpreview')) { return }
# MSP fleet: queue the same run for every customer tenant in GAPSIO_TENANTS (each runs in its own execution)
try { $n = Start-GapsioFleetRuns -Module 'purviewpreview'; if ($n) { Write-Information "Queued $n customer tenant run(s) for purviewpreview." -InformationAction Continue } } catch { Write-Warning "Customer tenant runs could not be queued: $($_.Exception.Message)" }
Invoke-GapsioPurviewPreviewCollection | Out-Null
