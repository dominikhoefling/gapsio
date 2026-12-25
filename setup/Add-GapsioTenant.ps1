#Requires -Version 7.2
<#
.SYNOPSIS
    MSP fleet: adds a customer tenant to a Gapsio installation (or removes it again) – one installation, many tenants.

.DESCRIPTION
    Gapsio reads customer tenants through the installation's data-access app registration (GAPSIO_DATA_APP_ID). The
    managed identity signs in to that app with a federated credential, so there is still no secret – also not for the
    customer tenants. Each customer tenant gives admin consent to the same read-only permissions; its data is stored
    separately under tenants/<tenant-id>/ in the installation's storage account.

    MSP side (default, signed in to the MSP tenant with "az login"):
      1. makes the data-access app multi-tenant (signInAudience AzureADMultipleOrgs) and registers the portal address as
         redirect URI for the consent page,
      2. adds or updates the tenant in the app setting GAPSIO_TENANTS (the Function App restarts),
      3. prints the admin consent link for the customer's Global Administrator or Privileged Role Administrator.

    Customer side (-ConsentOnly, signed in to the customer tenant): instead of the consent link, creates the service
    principal of the data-access app and grants exactly the permissions of the selected features (least privilege) –
    the same as Grant-GapsioPermissions.ps1 does in the home tenant.

    Requires (MSP side): Contributor on the resource group and owner of the data-access app or Application Administrator.

.EXAMPLE
    ./setup/Add-GapsioTenant.ps1 -ResourceGroup rg-gapsio -TenantId 3f1c…-…-… -Name 'Contoso Ltd'

.EXAMPLE
    # Only some modules for this customer
    ./setup/Add-GapsioTenant.ps1 -ResourceGroup rg-gapsio -TenantId 3f1c… -Name 'Fabrikam' -Modules endpoint,agents

.EXAMPLE
    # In the customer tenant (customer admin), instead of the consent link
    ./setup/Add-GapsioTenant.ps1 -ConsentOnly -DataAppId <appId> -Features Hunting,Indicators,Coverage,Response,Agents

.EXAMPLE
    ./setup/Add-GapsioTenant.ps1 -ResourceGroup rg-gapsio -TenantId 3f1c… -Remove
#>
[CmdletBinding(DefaultParameterSetName = 'Add')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Add')][Parameter(Mandatory, ParameterSetName = 'Remove')][string]$ResourceGroup,
    [Parameter(Mandatory, ParameterSetName = 'Add')][Parameter(Mandatory, ParameterSetName = 'Remove')][guid]$TenantId,
    [Parameter(ParameterSetName = 'Add')][string]$Name,
    [Parameter(ParameterSetName = 'Add')][ValidateSet('endpoint', 'agents', 'access', 'licensing', 'officepreview', 'purviewpreview', 'digest', 'tenant')][string[]]$Modules,
    [Parameter(Mandatory, ParameterSetName = 'Remove')][switch]$Remove,
    [Parameter(Mandatory, ParameterSetName = 'Consent')][switch]$ConsentOnly,
    [Parameter(Mandatory, ParameterSetName = 'Consent')][string]$DataAppId,
    [Parameter(ParameterSetName = 'Consent')][string[]]$Features = @('Hunting', 'Indicators', 'Coverage', 'Response', 'Agents'),
    [string]$SubscriptionId
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'GapsioSetup.ps1')
if (-not (Get-Command az -ErrorAction SilentlyContinue)) { throw 'Azure CLI (az) not found.' }
if ($SubscriptionId) { Invoke-Az -Arguments @('account', 'set', '--subscription', $SubscriptionId) | Out-Null }

# ---------------------------------------------------------------- Customer side
if ($ConsentOnly) {
    $featureList = Resolve-GapsioFeatures -Features $Features
    $acct = (Invoke-Az -Arguments @('account', 'show', '-o', 'json')) | ConvertFrom-Json
    Write-Step "Customer tenant $($acct.tenantId): Gapsio data access for app $DataAppId (features: $($featureList -join ', '))"
    $sp = Get-ServicePrincipalByAppId -AppId $DataAppId -Select 'id,appId,displayName'
    if (-not $sp) {
        $sp = Invoke-Graph -Method POST -Uri 'https://graph.microsoft.com/v1.0/servicePrincipals' -Body @{ appId = $DataAppId }
        Write-Ok "Enterprise application created: $($sp.displayName)"
    }
    else { Write-Ok "Enterprise application present: $($sp.displayName)" }
    $r = Grant-GapsioPermissions -PrincipalId $sp.id -Features $featureList -Prune
    Write-Ok "Permissions: $($r.granted) granted, $($r.present) already present, $($r.removed) removed"
    if (@($r.missing).Count) { Write-Note "Not available in this tenant: $(@($r.missing) -join ', ') – the matching checks are skipped with a notice." }
    Write-Host "`nDone. Tell your service provider that consent is granted; the next run reads this tenant."
    return
}

# ---------------------------------------------------------------- MSP side
$fa = Find-GapsioFunctionApp -ResourceGroup $ResourceGroup
if (-not $fa) { throw "No Gapsio Function App found in resource group '$ResourceGroup'." }
$settings = @{}
foreach ($s in ((Invoke-Az -Arguments @('functionapp', 'config', 'appsettings', 'list', '-g', $ResourceGroup, '-n', $fa.name, '-o', 'json')) | ConvertFrom-Json)) { $settings[$s.name] = $s.value }
$tid = $TenantId.ToString()
if ($tid -eq [string]$settings['GAPSIO_TENANT_ID']) { throw 'This is the tenant the installation runs in – it is always included.' }

# Current list, parsed like the Function App does (Get-GapsioTenants)
$entries = [System.Collections.Generic.List[object]]::new()
foreach ($e in (([string]$settings['GAPSIO_TENANTS']) -split '[;\r\n]+')) {
    $e = $e.Trim(); if (-not $e) { continue }
    $idPart, $rest = $e -split '=', 2
    $g = [guid]::Empty
    if (-not [guid]::TryParse($idPart.Trim(), [ref]$g)) { Write-Note "Invalid entry kept as is: $e"; $entries.Add([pscustomobject]@{ id = $null; raw = $e }); continue }
    $entries.Add([pscustomobject]@{ id = $g.ToString(); raw = $e })
}
$existing = $entries | Where-Object { $_.id -eq $tid } | Select-Object -First 1

if ($Remove) {
    Write-Step "Removing tenant $tid"
    if (-not $existing) { Write-Note 'Not in GAPSIO_TENANTS – nothing to do.'; return }
    $entries.Remove($existing) | Out-Null
}
else {
    $dataAppId = [string]$settings['GAPSIO_DATA_APP_ID']
    if (-not $dataAppId) {
        throw ('Customer tenants are read through a data-access app registration, and this installation uses the managed identity directly. ' +
            'Create one with ./setup/New-GapsioAppRegistrations.ps1 -SkipPortalApp and re-run Install-Gapsio.ps1 with -DataAppId <appId> (see docs/msp.md).')
    }
    Write-Step "Data-access app $dataAppId"
    $app = @((Invoke-Graph -Uri "https://graph.microsoft.com/v1.0/applications?`$filter=appId eq '$dataAppId'&`$select=id,appId,displayName,signInAudience,web").value) | Select-Object -First 1
    if (-not $app) { throw "App registration $dataAppId not found in this tenant (or no permission to read it)." }
    $hostName = $fa.name + '.azurewebsites.net'
    try { $custom = @((Invoke-Az -Arguments @('functionapp', 'show', '-g', $ResourceGroup, '-n', $fa.name, '--query', 'hostNames', '-o', 'json')) | ConvertFrom-Json) | Where-Object { $_ -notlike '*.azurewebsites.net' } | Select-Object -First 1; if ($custom) { $hostName = $custom } } catch { }
    $redirect = "https://$hostName/"
    $patch = @{}
    if ($app.signInAudience -ne 'AzureADMultipleOrgs') { $patch.signInAudience = 'AzureADMultipleOrgs' }
    $uris = @($app.web.redirectUris | Where-Object { $_ })
    if ($uris -notcontains $redirect) {
        # PATCH replaces the whole web object: keep its other settings
        $web = @{}; if ($app.web) { foreach ($p in $app.web.PSObject.Properties) { if ($p.Name -ne 'redirectUriSettings') { $web[$p.Name] = $p.Value } } }
        $web.redirectUris = @($uris + $redirect)
        $patch.web = $web
    }
    if ($patch.Count) {
        Invoke-Graph -Method PATCH -Uri "https://graph.microsoft.com/v1.0/applications/$($app.id)" -Body $patch | Out-Null
        Write-Ok "Multi-tenant, consent returns to $redirect"
    }
    else { Write-Ok 'Already multi-tenant' }

    $label = if ($Name) { $Name.Trim() } else { $tid }
    if ($label -match '[;=|\r\n]') { throw 'The name must not contain ; = | or line breaks.' }
    $entry = "$tid=$label$(if ($Modules) { '|' + (($Modules | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique) -join ',') })"
    Write-Step "Tenant $label ($tid)"
    if ($existing) { $existing.raw = $entry; Write-Ok 'Updated' } else { $entries.Add([pscustomobject]@{ id = $tid; raw = $entry }); Write-Ok 'Added' }
}

$value = ($entries | ForEach-Object raw) -join ';'
# Through a file: '|' and ';' would be shell syntax for az.cmd on Windows
$file = Join-Path ([IO.Path]::GetTempPath()) "gapsio-tenants-$([guid]::NewGuid().ToString('n')).json"
try {
    ConvertTo-Json -InputObject @{ GAPSIO_TENANTS = $value } | Set-Content -Path $file -Encoding utf8
    Invoke-Az -Arguments @('functionapp', 'config', 'appsettings', 'set', '-g', $ResourceGroup, '-n', $fa.name, '--settings', "@$file", '-o', 'none') | Out-Null
}
finally { Remove-Item -Path $file -Force -ErrorAction SilentlyContinue }
Write-Ok "GAPSIO_TENANTS: $(@($entries).Count) customer tenant(s) – the Function App restarts"

if ($Remove) {
    Write-Host "`nThe tenant is no longer read. Its stored history under tenants/$tid/ stays until the retention period ends."
    Write-Host 'Ask the customer to delete the enterprise application of the data-access app in their tenant.'
    return
}
$consent = "https://login.microsoftonline.com/$tid/adminconsent?client_id=$dataAppId&redirect_uri=$([uri]::EscapeDataString($redirect))"
Write-Host "`nNext step – a Global Administrator or Privileged Role Administrator of the customer opens:" -ForegroundColor Cyan
Write-Host "   $consent"
Write-Host '   (grants the read-only permissions of this installation; afterwards the browser lands on the Gapsio portal)'
Write-Host "Or the customer runs in their tenant:"
Write-Host "   ./setup/Add-GapsioTenant.ps1 -ConsentOnly -DataAppId $dataAppId -Features <features of this installation>"
Write-Host "`nThe next scheduled run includes the tenant. To start now: portal › Customers (MSP) › Run all tenants."
