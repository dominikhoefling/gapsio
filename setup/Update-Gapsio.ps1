#Requires -Version 7.2
<#
.SYNOPSIS
    Updates the Gapsio code of an existing installation to the latest (or a specific) release.

.DESCRIPTION
    Gapsio never updates itself. The portal shows when a new release is available; an administrator then runs:

        ./setup/Update-Gapsio.ps1 -ResourceGroup rg-gapsio

    What the script does:
      1. Finds the Gapsio Function App in the resource group and reads the installed version and features
      2. Downloads the release assets from GitHub (or uses -PackagePath for offline/air-gapped updates)
      3. Verifies the SHA256 checksums (and the GitHub build attestation if the GitHub CLI is installed)
      4. Checks whether the new release needs additional permissions for the installed features
         (reported; granted only with -GrantPermissions, which needs Privileged Role Administrator)
      5. Checks whether the release changes the Azure resources (template). If so, it tells you to run
         Install-Gapsio.ps1 from the release bundle with your usual parameters.
      6. Deploys the new function package. Settings, data, history and permissions stay as they are.

    Requires: Azure CLI signed in ("az login") with Contributor (or Website Contributor) on the resource group.

.EXAMPLE
    ./setup/Update-Gapsio.ps1 -ResourceGroup rg-gapsio -CheckOnly

.EXAMPLE
    ./setup/Update-Gapsio.ps1 -ResourceGroup rg-gapsio -Version 0.8.4

.EXAMPLE
    # Offline: release assets downloaded beforehand into one folder
    ./setup/Update-Gapsio.ps1 -ResourceGroup rg-gapsio -PackagePath ./release/gapsio-functionapp.zip
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$ResourceGroup,
    [string]$Version = 'latest',
    [string]$Repository,
    [string]$PackagePath,
    [string]$SubscriptionId,
    [switch]$CheckOnly,
    [switch]$GrantPermissions,
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'GapsioSetup.ps1')
if (-not $Repository) { $Repository = $script:GapsioRepository }

# ---------------------------------------------------------------- Installation
Write-Step 'Reading the installation'
if (-not (Get-Command az -ErrorAction SilentlyContinue)) { throw 'Azure CLI (az) not found.' }
if ($SubscriptionId) { Invoke-Az -Arguments @('account', 'set', '--subscription', $SubscriptionId) | Out-Null }
$fa = Find-GapsioFunctionApp -ResourceGroup $ResourceGroup
if (-not $fa) { throw "No Gapsio Function App found in resource group '$ResourceGroup'." }
$installed = if ($fa.tags.PSObject.Properties['gapsio-version']) { $fa.tags.'gapsio-version' } else { $null }
$installedTemplate = if ($fa.tags.PSObject.Properties['gapsio-template']) { $fa.tags.'gapsio-template' } else { $null }
$settings = @{}
foreach ($s in ((Invoke-Az -Arguments @('functionapp', 'config', 'appsettings', 'list', '-g', $ResourceGroup, '-n', $fa.name, '-o', 'json')) | ConvertFrom-Json)) { $settings[$s.name] = $s.value }
$modules = @(([string]$settings['GAPSIO_MODULES']) -split '[,; ]+' | Where-Object { $_ })
if (-not $modules) { $modules = @('endpoint', 'agents') }
$epFeatures = @(([string]$settings['GAPSIO_FEATURES']) -split '[,; ]+' | Where-Object { $_ })
if (-not $settings.ContainsKey('GAPSIO_FEATURES')) { $epFeatures = @('hunting', 'indicators') }
$features = @('Core') + @($epFeatures | ForEach-Object { if ($_ -ieq 'exo') { 'OfficePolicies' } else { (Get-Culture).TextInfo.ToTitleCase($_.ToLowerInvariant()) } }) +
    $(if ($settings['GAPSIO_DEVICE_INVENTORY'] -eq 'true') { 'Inventory' }) + $(if ($modules -contains 'agents') { 'Agents' }) + $(if ($modules -contains 'access') { 'Access' }) + $(if ($modules -contains 'licensing') { 'Licensing' }) + $(if ($modules -contains 'officepreview') { 'OfficePreview' }) + $(if ($modules -contains 'purviewpreview') { 'PurviewPreview' }) + $(if ($modules -contains 'digest') { 'Digest' }) + $(if ($modules -contains 'tenant') { 'Tenant' })
$features = @($features | Where-Object { $_ } | Select-Object -Unique)
Write-Ok "Function App:  $($fa.name)"
Write-Ok "Installed:     $(if ($installed) { $installed } else { 'unknown (installed before version tags existed)' })"
Write-Ok "Features:      $($features -join ', ')"

# ---------------------------------------------------------------- Release assets
$work = Join-Path ([IO.Path]::GetTempPath()) "gapsio-update-$([guid]::NewGuid().ToString('n'))"
New-Item -ItemType Directory -Force -Path $work | Out-Null
try {
    if ($PackagePath) {
        Write-Step 'Using the local release assets'
        $src = Split-Path (Resolve-Path $PackagePath).Path -Parent
        Copy-Item (Resolve-Path $PackagePath).Path (Join-Path $work 'gapsio-functionapp.zip')
        foreach ($n in 'SHA256SUMS', 'permissions.json', 'release.json') { if (Test-Path (Join-Path $src $n)) { Copy-Item (Join-Path $src $n) $work } }
        $releaseUrl = $null
    }
    else {
        Write-Step "Downloading release '$Version' from github.com/$Repository"
        if ($Repository -like 'OWNER/*') { throw 'The release repository is not configured yet. Pass -Repository <owner>/<repo>.' }
        $headers = @{ 'User-Agent' = 'Gapsio-Update'; Accept = 'application/vnd.github+json' }
        if ($env:GITHUB_TOKEN) { $headers.Authorization = "Bearer $env:GITHUB_TOKEN" }
        $relPath = if ($Version -eq 'latest') { 'latest' } else { "tags/v$($Version -replace '^v', '')" }
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repository/releases/$relPath" -Headers $headers
        $releaseUrl = $rel.html_url
        foreach ($n in 'gapsio-functionapp.zip', 'SHA256SUMS', 'permissions.json', 'release.json') {
            $asset = @($rel.assets) | Where-Object { $_.name -eq $n } | Select-Object -First 1
            if (-not $asset) { if ($n -in 'gapsio-functionapp.zip', 'SHA256SUMS') { throw "Release $($rel.tag_name) has no asset '$n'." } else { continue } }
            if ($env:GITHUB_TOKEN) { Invoke-WebRequest -Uri $asset.url -Headers @{ 'User-Agent' = 'Gapsio-Update'; Authorization = "Bearer $env:GITHUB_TOKEN"; Accept = 'application/octet-stream' } -OutFile (Join-Path $work $n) }
            else { Invoke-WebRequest -Uri $asset.browser_download_url -Headers @{ 'User-Agent' = 'Gapsio-Update' } -OutFile (Join-Path $work $n) }
        }
        Write-Ok "Release $($rel.tag_name) ($($rel.published_at))"
    }

    # Integrity
    $pkg = Join-Path $work 'gapsio-functionapp.zip'
    $sumFile = Join-Path $work 'SHA256SUMS'
    if (Test-Path $sumFile) {
        $checked = @()
        foreach ($line in Get-Content $sumFile) {
            if ($line -notmatch '^([0-9a-f]{64})\s+\*?(.+)$') { continue }
            $name = $Matches[2].Trim(); $expected = $Matches[1]
            $f = Join-Path $work $name
            if (-not (Test-Path $f)) { continue }
            $actual = (Get-FileHash -Algorithm SHA256 $f).Hash.ToLowerInvariant()
            if ($actual -ne $expected) { throw "Checksum mismatch for $name – the download is corrupt or was tampered with. Nothing was changed." }
            $checked += $name
        }
        # The package itself must be listed – a SHA256SUMS without it would otherwise "verify" nothing
        if ($checked -notcontains 'gapsio-functionapp.zip' -and -not $Force) { throw 'SHA256SUMS has no checksum for gapsio-functionapp.zip. Use -Force to deploy an unverified package.' }
        Write-Ok "SHA256 checksums verified ($($checked -join ', '))"
    }
    elseif (-not $Force) { throw 'SHA256SUMS missing next to the package. Use -Force to deploy an unverified package.' }
    if (-not $PackagePath -and (Get-Command gh -ErrorAction SilentlyContinue)) {
        & gh attestation verify $pkg --repo $Repository *> $null
        if ($LASTEXITCODE -eq 0) { Write-Ok 'Build attestation verified (built by the GitHub release workflow)' } else { Write-Note 'Build attestation could not be verified (gh attestation verify).' }
    }

    $target = Get-GapsioPackageVersion -Path $pkg
    if (-not $target) { throw 'The package does not contain the Gapsio module.' }
    Write-Ok "Target version: $target"
    $newer = if ($installed) { $a = [version]($target -replace '[-+].*$', ''); $b = [version]($installed -replace '[-+].*$', ''); $a.CompareTo($b) } else { 1 }
    if ($newer -le 0 -and -not $Force) {
        Write-Ok "Gapsio is up to date ($installed)."
        return
    }

    # ---------------------------------------------------------------- Permissions of the new release
    Write-Step 'Checking permissions for the installed features'
    if (Test-Path (Join-Path $work 'permissions.json')) { $script:GapsioPermissionsPath = Join-Path $work 'permissions.json' }
    $principalId = $null
    if ($settings['GAPSIO_DATA_APP_ID']) {
        $sp = Get-ServicePrincipalByAppId -AppId $settings['GAPSIO_DATA_APP_ID'] -Select 'id,appId,displayName'
        $principalId = $sp.id
        $who = "data-access app $($settings['GAPSIO_DATA_APP_ID'])"
    }
    else {
        $principalId = ((Invoke-Az -Arguments @('identity', 'list', '-g', $ResourceGroup, '--query', "[?ends_with(name, '-runner')] | [0].principalId", '-o', 'tsv')) ?? '').Trim()
        $who = 'managed identity'
    }
    $missing = @()
    if ($principalId) {
        try { $missing = Get-GapsioMissingPermissions -PrincipalId $principalId -Features $features }
        catch { Write-Note "Permissions could not be read ($($_.Exception.Message)). Check them with Grant-GapsioPermissions.ps1 -ShowOnly." }
    }
    if ($missing.Count) {
        Write-Note "The new release needs additional permissions for the $who`: $($missing -join ', ')"
        if ($GrantPermissions -and -not $CheckOnly) {
            $r = Grant-GapsioPermissions -PrincipalId $principalId -Features $features
            Write-Ok "$($r.granted) permission(s) granted"
        }
        else { Write-Host "     Grant them (Privileged Role Administrator): ./setup/Update-Gapsio.ps1 -ResourceGroup $ResourceGroup -GrantPermissions" }
    }
    else { Write-Ok 'No additional permissions needed' }

    # ---------------------------------------------------------------- Infrastructure changes
    $relMeta = if (Test-Path (Join-Path $work 'release.json')) { Get-Content -Raw (Join-Path $work 'release.json') | ConvertFrom-Json } else { $null }
    $infraChanged = $relMeta -and $relMeta.templateSha256 -and $installedTemplate -and ($relMeta.templateSha256 -ne $installedTemplate)
    if ($infraChanged) {
        Write-Note 'This release also changes the Azure resources (template). After the code update, download gapsio.zip of this release'
        Write-Host '     and run setup/Install-Gapsio.ps1 with your usual parameters (idempotent, keeps data and settings).'
    }

    if ($CheckOnly) {
        Write-Host ''
        Write-Ok "Update available: $(if ($installed) { $installed } else { '?' }) → $target$(if ($releaseUrl) { "   $releaseUrl" })"
        return
    }

    # ---------------------------------------------------------------- Deploy
    Write-Step "Deploying Gapsio $target"
    if (-not $PSCmdlet.ShouldProcess($fa.name, "Deploy Gapsio $target")) { return }
    # Timer functions bind their schedule to an app setting; add settings introduced by newer releases so the code can start
    if (-not $settings['GAPSIO_REPORT_SCHEDULE']) {
        Invoke-Az -Arguments @('functionapp', 'config', 'appsettings', 'set', '-g', $ResourceGroup, '-n', $fa.name, '--settings', 'GAPSIO_REPORT_SCHEDULE=0 30 6 * * 1', '-o', 'none') -AllowFailure | Out-Null
        Write-Ok 'Setting GAPSIO_REPORT_SCHEDULE added (weekly report, off until GAPSIO_REPORT_WEBHOOK is set)'
    }
    $deployed = $false
    for ($i = 1; $i -le 4 -and -not $deployed; $i++) {
        $r = Invoke-Az -Arguments @('functionapp', 'deployment', 'source', 'config-zip', '-g', $ResourceGroup, '-n', $fa.name, '--src', $pkg, '-o', 'none') -AllowFailure
        if ($null -ne $r) { $deployed = $true } else { Write-Note "Attempt $i failed, waiting 20 s …"; Start-Sleep -Seconds 20 }
    }
    if (-not $deployed) { throw 'The package could not be deployed. The previous version keeps running.' }
    Set-GapsioVersionTags -ResourceGroup $ResourceGroup -FunctionAppName $fa.name -Version $target
    Write-Ok "Gapsio $target deployed. Data, history, settings and permissions are unchanged."
    if ($releaseUrl) { Write-Host "     Release notes: $releaseUrl" }
}
finally { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue }
