---
title: Microsoft Purview Endpoint DLP Readiness – Silent Devices, Overrides & BehaviorInfo
description: "Audit Microsoft Purview Data Loss Prevention readiness: capable vs silent Endpoint DLP devices, DLP overrides, sensitivity label downgrades, compliance roles, and Defender XDR BehaviorInfo alert tuning."
---

# Purview DLP preview (optional, private preview)

The `purviewpreview` module shows how ready a tenant is for Microsoft Purview Data Loss Prevention. It reads data only and changes nothing.

## Enable

```powershell
./setup/Install-Gapsio.ps1 -ResourceGroup rg-gapsio -Features Hunting,Indicators,Coverage,Response,Agents,Purview
```

(`Purview` is an alias for `PurviewPreview`.) On an existing installation, run `./setup/Update-Gapsio.ps1` with the same `-Features` value.

## What it collects

| Area | Source | Output |
|---|---|---|
| Licences | `subscribedSkus` and user licence details | 15 DLP capabilities with the number of users per plan |
| Purview roles | Entra role assignments and PIM eligibility | Holders of 8 Purview-related roles, active and eligible |
| Sensitivity labels | Graph `dataSecurityAndGovernance`, falling back to `informationProtection` | Label inventory |
| Devices and activity | 15 Advanced Hunting probes (`DeviceInfo`, `CloudAppEvents`, `AlertInfo`, `BehaviorInfo`/`BehaviorEntities`, `DeviceFileEvents`), incl. AI/Copilot DLP signals, alert-tuning behaviors and cross-check against devices running local AI agents | Endpoint DLP readiness, DLP matches, behaviors vs. alerts, AI/agent DLP events, file activity and combined local-agent DLP gaps |

- The timer `CollectPurviewPreview` runs every 6 hours.
- Results go to `state/purview-preview-latest.json`.
- Portal views: *Purview*, *Devices*, *Licensing*, *Access* and *Hunting*.

## Permissions (application, read-only)

`ThreatHunting.Read.All`, `Organization.Read.All`, `User.Read.All`, `RoleManagement.Read.Directory`, `InformationProtectionPolicy.Read.All`.

## Limitations

- This is a private preview, so the probes and findings may change.
- Label reads return 403 until the token refreshes after the permissions are granted, which takes up to about 1 hour.
- DLP policies themselves are not available through Graph. Gapsio infers coverage from licences and telemetry. For client-side file-level troubleshooting (`MDEClientAnalyzer.cmd -t` / `DisplayExtendedAttribute.exe`), use the free local browser analyzer at [gapsio.cloud/tools/dlp-analyzer](https://gapsio.cloud/tools/dlp-analyzer).
- Since October 2026 Defender XDR's built-in alert tuning may classify DLP signals as `BehaviorInfo`/`BehaviorEntities` rather than `AlertInfo`; Gapsio checks both tables and raises an informational finding when alerts are suppressed into behaviors.
