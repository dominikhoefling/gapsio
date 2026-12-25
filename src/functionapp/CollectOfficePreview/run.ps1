param($Timer)
Import-Module Gapsio
if (-not (Test-GapsioModuleEnabled -Name 'officepreview')) { return }
# MSP fleet: queue the same run for every customer tenant in GAPSIO_TENANTS (each runs in its own execution)
try { $n = Start-GapsioFleetRuns -Module 'officepreview'; if ($n) { Write-Information "Queued $n customer tenant run(s) for officepreview." -InformationAction Continue } } catch { Write-Warning "Customer tenant runs could not be queued: $($_.Exception.Message)" }
Invoke-GapsioOfficePreviewCollection | Out-Null
