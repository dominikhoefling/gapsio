param($Timer)
Import-Module Gapsio
# The tenant baseline (Entra ID checks from CIS/CISA SCuBA, Microsoft Secure Score) is optional – only run when enabled in GAPSIO_MODULES.
if (-not (Test-GapsioModuleEnabled -Name 'tenant')) { Write-Information 'Module tenant is not enabled – skipped.' -InformationAction Continue; return }
Invoke-GapsioTenantCollection | Out-Null
