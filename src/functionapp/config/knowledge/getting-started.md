---
title: Quick Start – Deploy Gapsio in Azure Cloud Shell in 10 Minutes
description: Step-by-step quick start to deploy Gapsio into your Azure subscription from Azure Cloud Shell with read-only Microsoft Graph and Defender permissions and zero client secrets.
---

# Quick start

This installs Gapsio with the default features (Endpoint with Advanced Hunting, allow indicators and coverage gaps, AI agents) into a
new resource group. It takes about 10 minutes; the first complete picture is available after up to 24 hours (see
[First run](#install)). Gapsio runs as the free [Community edition](licensing.md) until you enter a licence key, and
the Azure resources it creates usually cost a few euros per month ([operations](operations.md)).

## What you need

- Azure: **Owner** (or Contributor + User Access Administrator) on the subscription or resource group
- Entra ID: **Application Administrator** and **Privileged Role Administrator** – or let your identity team prepare
  the app registrations ([separation of duties](separation-of-duties.md))
- Microsoft Defender for Endpoint P2 / Defender XDR (for Advanced Hunting) and Intune
- **Azure Cloud Shell (PowerShell)** – PowerShell 7 and the Azure CLI are already there. Locally you need
  PowerShell 7.2+ and the Azure CLI (`brew install powershell azure-cli` or `winget install Microsoft.PowerShell Microsoft.AzureCLI`).

## Install

```powershell
# 1. Download and extract the latest release
Invoke-WebRequest https://github.com/dominikhoefling/gapsio/releases/latest/download/gapsio.zip -OutFile gapsio.zip
Expand-Archive gapsio.zip -DestinationPath . -Force
cd gapsio

# 2. Optional: see exactly which permissions will be granted
./setup/Install-Gapsio.ps1 -ShowPermissions

# 3. Install
az login            # not needed in Cloud Shell
./setup/Install-Gapsio.ps1 -ResourceGroup rg-gapsio -Location westeurope
```

At the end the script prints the portal URL. Sign in with an account that has the **Gapsio Administrator** app role
(the installing account gets it automatically; add more with `-AdminGroupId`).

!!! note "First run"
    New Graph permissions take effect with the managed identity's next token – usually within an hour, at most 24 hours.
    Missing data in the first run shows up as notices (HTTP 403) in the portal – click **Collect now** later. Device state from Defender (tamper protection, running mode) is refreshed
    by Defender every few hours, so the full picture is available by the next day.

## Next steps

- Try without deploying Azure first: [30-second Quick Audit (`Invoke-GapsioQuickAudit.ps1`)](quick-audit.md)
- Choose features: [features and permissions](permissions.md)
- All installation options, device inventory, Deploy to Azure: [installation](installation.md)
- Keep Gapsio current: [updates](updates.md)

## Script reference (GitHub)

If you need the full parameter surface for install/update/permission flows:

- [`setup/Install-Gapsio.ps1`](https://github.com/dominikhoefling/gapsio/blob/main/setup/Install-Gapsio.ps1)
- [`setup/Update-Gapsio.ps1`](https://github.com/dominikhoefling/gapsio/blob/main/setup/Update-Gapsio.ps1)
- [`setup/Grant-GapsioPermissions.ps1`](https://github.com/dominikhoefling/gapsio/blob/main/setup/Grant-GapsioPermissions.ps1)

Use `Get-Help` locally for the exact release package version you run.
