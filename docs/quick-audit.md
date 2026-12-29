---
title: 30-Second Quick Audit – Run Gapsio Without Azure Deployment
description: Run a single read-only PowerShell script (Invoke-GapsioQuickAudit.ps1) with your existing az login session to generate an offline HTML security report with top 5 Microsoft Defender, Entra ID and MDO gaps.
---

# 30-second Quick Audit (no Azure deployment)

Want to see the highest-impact gaps in a Microsoft 365 tenant **before** deploying an Azure Function App and Storage Account?
`tools/Invoke-GapsioQuickAudit.ps1` runs completely locally or in Azure Cloud Shell using your existing `az login` session –
read-only, zero third-party PowerShell modules, zero writes, and outputs one self-contained HTML report.

## Run in 30 seconds

```powershell
# 1. Download the script from the latest release bundle (or directly from main)
Invoke-WebRequest https://raw.githubusercontent.com/dominikhoefling/gapsio/main/tools/Invoke-GapsioQuickAudit.ps1 -OutFile Invoke-GapsioQuickAudit.ps1

# 2. Sign in (not needed inside Azure Cloud Shell)
az login

# 3. Generate the offline HTML report (use -Lang de for German)
./Invoke-GapsioQuickAudit.ps1 -Lang en -OpenReport
```

The script writes `gapsio-quick-audit-<timestamp>.html` locally and prints a compact severity summary.

## What it checks

Every check degrades gracefully to **skipped** if your account lacks the corresponding read permission – nothing fails the run:

| Area | Check | Mapping |
|---|---|---|
| Endpoint (Intune) | Broad Defender AV exclusions (`C:\`, `%userprofile%`, `*.exe`, `powershell.exe` …), `DisableLocalAdminMerge`, ASR Audit/Off ratio | ISO A.8.7, A.8.9 · NIS2 (g) |
| Conditional Access | Missing Device Code Flow block, missing Legacy Auth block, missing phishing-resistant MFA for admin roles, report-only policies, `All users` without break-glass exclusions | ISO A.5.15, A.8.2, A.8.5 · NIS2 (b), (f), (j) |
| Privileged Roles | Standing permanent Global Administrators (> 4) and Security Administrators | ISO A.8.2 · NIS2 (i) |
| Advanced Hunting *(optional)* | Tamper Protection off, Passive mode, Windows clients below Defender platform `4.18.2608` (ClickFix), Phish/Malware still in inboxes, Purview `BehaviorInfo` vs. `AlertInfo` | ISO A.8.1, A.8.7, A.8.8, A.8.12 · NIS2 (b), (e), (f), (g) |

## Quick Audit vs. full Gapsio installation

| Capability | Quick Audit (`Invoke-GapsioQuickAudit.ps1`) | Full Gapsio (Azure Function App) |
|---|---|---|
| Deployment time | ~30 seconds, zero Azure resources | ~10 minutes (Cloud Shell) |
| Local device exclusions & effective ASR mode | – | Windows, macOS & Linux |
| AI agents (Entra Agent ID, Agent 365, MCP) | – | Full inventory & Conditional Access |
| 400-day drift history & risk acceptances | – | Dated snapshots + audit trail |
| Executive Report PDF / CSV & weekly Teams report | Single HTML snapshot | Full PDF/CSV + scheduled adaptive card |

When you want continuous verification, follow the [Quick start](getting-started.md) – or try the [free browser tools](https://gapsio.cloud/tools) for single-file diagnostics (`MDEClientAnalyzer`, E-Mail headers, Conditional Access JSON, DWU calculator).
