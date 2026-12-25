---
title: Gapsio – Self-Hosted Microsoft Defender, Intune, Entra Agent ID, MDO & Purview Posture Audit
description: Open-source (MIT), self-hosted security posture platform for Microsoft Defender for Endpoint, Intune, Defender for Office 365, Purview DLP, Entra Agent ID & Unified RBAC. Runs read-only in your Azure subscription with ISO 27001 & NIS2 / BSIG § 30 evidence.
---

# Gapsio – Effective Microsoft Security & AI Agent Posture

**Configured isn't protected.** Gapsio shows where protection in Microsoft Defender, Intune, Office 365, Purview DLP, and AI agents **actually** has gaps – not just what is configured in tenant policies.

It runs entirely in your own Azure subscription: snapshots stay in your own Storage Account with no vendor telemetry (optional webhooks and the optional assistant send data only to destinations you configure), there are no client secrets, storage keys, or third-party dependencies, and every check uses granular, read-only permissions granted per feature.

[Explore the interactive live demo](https://gapsio.cloud/docs/demo/){ .md-button .md-button--primary }
[10-minute quick start](getting-started.md){ .md-button }
[Website & Enterprise key](https://gapsio.cloud/#pricing){ .md-button }

<div class="grid cards" markdown>

- **Endpoint (Defender for Endpoint & Intune)** – exclusions from every source across Windows, macOS, and Linux (Intune, local on devices, allow indicators), EDR-blinding exclusions, exclusions with zero 30-day activity, effective ASR rules per device and MachineGroup, MDAV baseline drift, Intune policy conflicts, USB Device Control gaps, exploitable CVEs on devices with weakened protection, Attack Disruption readiness, ClickFix readiness, and custom detection rules. [Endpoint module](modules/endpoint.md)
- **AI agents (Entra Agent ID, Agent 365 & Endpoint Agents)** – cloud AI agents with blueprint, agent identity, and agent user IDs, Conditional Access coverage, standing privileged Entra roles, Hard Deletion Protection, Device Code flow checks, plus local AI agents on endpoints with auto-approve, MCP servers, and prompt-injection runtime protection. [AI agents module](modules/agents.md)
- **Defender for Office 365 (all workloads)** – Exchange Online, Microsoft Teams, SharePoint Online, and OneDrive telemetry via `ThreatHunting.Read.All`: phish/malware left in inboxes, allow bypasses, Safe Links click-throughs and workload gaps, malicious SPO/OneDrive files, click-to-alert chains, outbound compromise signals, and 400-day anti-phish/policy drift. [Office module](modules/office-preview.md)
- **Access (Defender XDR Unified RBAC)** – who holds which Defender XDR role (direct, group, PIM eligible, Entra Access Package), for which data sources, and whether active permissions were ever used, plus *sign-in reality*: successful Entra sign-ins that Conditional Access should have stopped (legacy authentication, risky sign-ins, no MFA) – plus a self-service *My access* view. [Access module](modules/access.md)
- **MDE Licensing & Purview DLP Readiness** – Defender for Endpoint P1/P2/Business SKU entitlements vs onboarded client devices and primary users ([Licensing](modules/licensing.md)), plus Purview Endpoint DLP silent vs active capable devices, rule overrides, label downgrades, and Defender XDR `BehaviorInfo` alert-tuning visibility ([Purview DLP](modules/purview-preview.md)).
- **Audit Evidence, Executive Report & Change Digest** – dated snapshots (optional WORM immutability), drift history, risk acceptances with audit trail, Microsoft Message Center deadlines ([Change digest](modules/digest.md)), an Entra ID baseline from CIS & CISA SCuBA with Microsoft Secure Score ([Tenant baseline](modules/tenant.md)), and printable **ISO/IEC 27001:2022** & **NIS2 Art. 21(2) / BSIG § 30** evidence and management Executive Reports ([Compliance mapping](compliance.md)), plus an optional [weekly report](reports.md) to Microsoft Teams or a Power Automate e-mail flow.
- **MSP fleet** – one installation for many customer tenants: read-only admin consent per customer, separate storage per tenant, a fleet overview with open findings, stale data and licences per tenant, and a tenant switcher – still without a single secret. [MSP fleet](msp.md)

</div>

## How Gapsio complements Microsoft Secure Score, Defender Portal & Maester

| Question | Microsoft Secure Score / Defender Portal | Maester & tenant test suites | Gapsio |
|---|---|---|---|
| **What is measured?** | Tenant recommendations & portal-scoped views | Policy & tenant configuration tests (Entra / Exchange / Conditional Access) | **Effective state on devices, workloads & AI agents** by correlating policies + Advanced Hunting + Defender APIs |
| **Hidden exclusions & conflicts** | Spread across Intune policies, local registry/`mdatp`, and indicators | Not measured per endpoint | Collects every policy, local, indicator & EDR exclusion, flags unused exclusions (30d) and Intune policy conflicts |
| **AI agent security** | Split across Entra, Copilot admin & Defender | Partial Conditional Access checks | End-to-end cloud (`Entra Agent ID`, `Agent 365`) + local endpoint AI agents, MCP servers & prompt-injection readiness |
| **Defender for Office 365 & Purview** | Separate portals, 30-day hunting window | Config-level policy checks | Outcome telemetry (threats still in inboxes, allow bypasses, click-to-alert chains, `BehaviorInfo` DLP tuning, 400d policy drift) |
| **Audit & NIS2 / ISO 27001 proof** | Point-in-time portal exports | Test run HTML report | Dated Azure Storage snapshots (optional WORM), drift log, accepted-risk register, and printable ISO 27001 / NIS2 Executive Report |

## How it works

```
Your subscription / resource group
┌──────────────────────────────────────────────────────────────────────┐
│  Function App (Flex Consumption, PowerShell 7.4)                     │
│   ├─ daily collection ──► Microsoft Graph, Advanced Hunting,         │
│   │                       Defender for Endpoint API (read-only)      │
│   ├─ API + portal  ◄── Entra ID sign-in (no client secret)           │
│   └─ managed identity ──► storage account (Entra auth only)          │
└──────────────────────────────────────────────────────────────────────┘
```

1. An administrator installs Gapsio with one script (Azure Cloud Shell is enough) – see the [quick start](getting-started.md).
2. Gapsio collects once a day and on demand ("Collect now" in the portal).
3. Administrators review findings, exclusions, ASR, baseline drift, MDO/Purview outcomes, AI agents, and ISO 27001 / NIS2 evidence in English or German.
4. New releases are announced in the portal; you update with one command – see [updates](updates.md).

## Principles

- **Self-hosted & empty SBOM** – the Function App and snapshot storage run in your Azure subscription with zero PowerShell Gallery or npm dependencies; optional outbound flows are described below ([security review](trust.md)).
- **Least privilege** – each feature adds only the read-only permissions it needs ([features and permissions](permissions.md)).
- **No secrets** – managed identity, workload identity federation, App Service Authentication without a client secret.
- **Fits large organisations** – the identity team can create the app registrations up front, the Azure team only attaches them ([separation of duties](separation-of-duties.md)).
- **Open core, honest licensing** – every security check is free under the MIT License; the offline Enterprise key lifts the 10-row portal cap and unlocks governance workflows ([open-core promise](manifesto.md)).

## Frequently asked questions

### Does any tenant data leave our Azure subscription?
Gapsio stores snapshots in the Storage Account deployed into your own Azure subscription. There is no vendor telemetry, no phone-home licence check, and no third-party code. If enabled, webhooks send finding data to your configured destination, and the assistant sends context to your configured Azure OpenAI deployment. Microsoft Graph, Advanced Hunting, and Defender API processing regions are governed by Microsoft services; Gapsio does not guarantee regional confinement for those calls.

### Can we run Gapsio alongside Maester or Microsoft Secure Score?
Yes – they complement each other well. Keep Maester in CI/CD for Entra and tenant configuration regression tests, and run Gapsio daily to verify what actually reaches endpoints, which exclusions or allows weaken protection in practice, and how posture drifts over 365+ days.

### How does Gapsio help with NIS2 (BSIG § 30) and ISO/IEC 27001:2022 audits?
Every finding and documented risk acceptance is mapped to ISO/IEC 27001:2022 Annex A and NIS2 Article 21(2) / German BSIG § 30 controls in *History › Audit evidence* and condensed into a management-ready PDF/CSV in *History › Executive report*. Combine `-EnableImmutability` with `-SnapshotRetentionDays` for tamper-evident WORM retention.

