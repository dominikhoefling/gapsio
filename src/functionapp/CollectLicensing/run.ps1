param($Timer)
Import-Module Gapsio
# The "licensing" module (Defender for Endpoint licence indication) is optional – only run when enabled in GAPSIO_MODULES.
if (-not (Test-GapsioModuleEnabled -Name 'licensing')) { Write-Information 'Module licensing is not enabled – skipped.' -InformationAction Continue; return }
# MSP fleet: queue the same run for every customer tenant in GAPSIO_TENANTS (each runs in its own execution)
try { $n = Start-GapsioFleetRuns -Module 'licensing'; if ($n) { Write-Information "Queued $n customer tenant run(s) for licensing." -InformationAction Continue } } catch { Write-Warning "Customer tenant runs could not be queued: $($_.Exception.Message)" }
Invoke-GapsioLicensingCollection | Out-Null
