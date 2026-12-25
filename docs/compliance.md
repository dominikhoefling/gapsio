---
title: ISO 27001, NIS2 (BSIG § 30), NIST CSF 2.0 & SOC 2 Compliance Mapping
description: Map Microsoft Defender, Intune, Office 365, Purview DLP, Entra Agent ID, and Unified RBAC posture findings to ISO/IEC 27001:2022 Annex A, NIS2 Art. 21(2) / BSIG § 30, NIST CSF 2.0, SOC 2, and GDPR.
---

# Compliance mapping

Gapsio is **not** a compliance tool and does not certify anything. It produces evidence – dated snapshots, findings and a change history – that auditors regularly ask for when they assess how an organisation protects its endpoints, collaboration workloads, AI agents and privileged access. This page maps that evidence to the controls it typically supports, so that you can point an auditor to the right export instead of building the evidence by hand.

!!! warning "Evidence, not certification"
    Every control below still needs a policy, an owner and a process around it. Gapsio shows *what the tenant looks like*; it cannot show that someone reviewed it. Treat the portal, the exports and the change history as inputs to your own review, not as the review itself.

## What Gapsio provides as evidence

| Evidence | Where | Typical use |
|---|---|---|
| Daily snapshot per module (`endpoint`, `agents`, `access`, `licensing`, `officepreview`, `digest`, `tenant`) | `state/*-latest.json`, dated copies in `snapshots/` | Point-in-time proof of coverage and configuration |
| Purview DLP preview latest snapshot | `state/purview-preview-latest.json` only; overwritten on collection, no dated copies or snapshot WORM retention | Current observations; archive exports separately for dated audit evidence |
| Findings with severity, category and affected devices/identities | Portal → Findings, API `/api/findings`, CSV export | Open risk register, remediation tracking |
| Change history (new/resolved findings, new devices, setting changes) | Portal → Changes, `state/changes.json` | Proof that drift is detected and acted on |
| Baseline comparison against the Defender Antivirus baseline | Portal → Baseline, [Customising the baseline](baseline.md) | Configuration standard and deviations |
| Device inventory with onboarding, sensor health, AV mode, third-party AV/EDR | Portal → Devices | Asset inventory of protected endpoints |
| MDE licence indication (plans owned vs. users vs. devices) | Portal → Licensing (MDE), [Licensing module](modules/licensing.md) | Licence compliance, cost control |
| Privileged role and PIM observations | Portal → Access, [Access module](modules/access.md) | Access reviews |
| Audit evidence & Executive report | Portal → Audit evidence / Executive report | Printable PDF/CSV control mapping for ISO 27001 & NIS2 / BSIG § 30 |
| Portal access log (who viewed what, admin actions) | Function App logs / Application Insights | Accountability for the evidence itself |

All exports are UTC-stamped and contain the Gapsio version that produced them.

## ISO/IEC 27001:2022 – Annex A

| Control | Title | How Gapsio helps | Module |
|---|---|---|---|
| A.5.9 | Inventory of information and other associated assets | Device list with onboarding state, OS, last seen; devices seen by Intune/Entra but not onboarded to Defender; MDE entitlement vs onboarded endpoint reconciliation | Endpoint, Licensing |
| A.5.15 / A.5.18 | Access control / Access rights | Privileged role assignments, permanent vs. eligible (PIM), stale or orphaned assignments | Access |
| A.5.32 | Intellectual property rights | Indication whether MDE plans owned cover the users and devices actually protected; over-consumption finding | Licensing |
| A.8.1 | User endpoint devices | Defender AV mode (active/passive/disabled), real-time protection, tamper protection, EDR sensor health per device | Endpoint |
| A.8.7 | Protection against malware | Baseline comparison of Defender Antivirus settings, signature age, cloud protection, ASR rules; third-party AV/EDR running alongside Defender; Defender for Office 365 all-workloads telemetry (Exchange, Teams, SharePoint/OneDrive); Office policy baseline (anti-malware, Safe Attachments, anti-spam settings against Microsoft Standard/Strict) | Endpoint, Office |
| A.8.8 | Management of technical vulnerabilities | Onboarding gaps (devices without EDR sensor are blind to vulnerability management), exploitable vulnerabilities on devices with weakened protection or internet exposure | Endpoint |
| A.8.9 | Configuration management | Baseline and drift history; setting changes appear in the change history with date; Office policy baseline against Microsoft Standard/Strict | Endpoint, Office |
| A.8.23 | Web filtering | Office policy baseline: Safe Links settings (time-of-click URL scanning, click-through) and their coverage | Office |
| A.8.15 / A.8.16 | Logging / Monitoring activities | Sensor health, devices not reporting, inactive devices, Purview `BehaviorInfo` alert-tuning signals; Gapsio's own portal access log | Endpoint, Purview, Core |
| A.8.2 | Privileged access rights | PIM usage, break-glass accounts, role assignments outside PIM | Access |
| A.8.5 | Secure authentication | Successful sign-ins with legacy authentication, without MFA or without any Conditional Access policy; Conditional Access coverage of AI agents | Access, Agents |
| A.5.14 | Information transfer | Office policy baseline: anti-spam, anti-phishing, auto-forwarding and DKIM settings of email | Office |
| A.5.23 | Information security for use of cloud services | Visibility of AI agents (Copilot Studio, Azure AI) and whether they are covered by Defender; MDO SharePoint/OneDrive/Teams malware exposure | Agents, Office |
| A.7.10 / A.8.12 | Storage media / Data leakage prevention | USB storage in use versus device control policies; Purview Endpoint DLP active vs silent devices, DLP overrides, and label downgrades | Endpoint, Purview |
| A.8.16 | Monitoring activities | Custom detection rules that were switched off, fail or are disabled | Endpoint (`Detections`) |
| A.5.24 / A.5.26 | Incident management planning / Response to incidents | Response readiness and the prerequisites of automatic attack disruption | Endpoint |

## NIS2 – Article 21(2) / BSIG § 30

| Measure | Title | How Gapsio helps |
|---|---|---|
| (a) | Policies on risk analysis and information system security | Defender baseline vs. effective state, policy conflicts, combined findings, dynamic agent risk, Microsoft service changes |
| (b) | Incident handling | Response readiness, attack disruption prerequisites, custom detection rules that stopped, MDO click-to-alert chains & outbound compromise signals |
| (d) | Supply chain security | Unpinned/untrusted MCP servers, unapproved local agents, third-party cloud agent posture, broad exclusions, MDO third-party allows |
| (e) | Security in acquisition, development and maintenance, including vulnerability handling | Update findings (Defender platform, engine and signature age, update rings), exploitable vulnerabilities (CVEs with exploit on weakened or internet-facing devices), Microsoft change digest, MCP servers, maintained email protection policies (Office policy baseline) |
| (f) | Assessing the effectiveness of risk-management measures | Baseline versus effective state, policy conflicts, dependency and combined findings, coverage gaps, Purview & change digest, Office policies against Microsoft Standard/Strict |
| (g) | Basic cyber hygiene practices | Exclusions, allow indicators, ASR rules, device state, device control, MDO all-workloads protection (attachments, Safe Links, anti-phish), mail flow rule bypasses, DKIM, auto-forwarding & Purview DLP |
| (i) | Access control policies and asset management | Defender roles and their use, API apps, device, licence, and agent inventory |
| (j) | Multi-factor or continuous authentication | Sign-ins without MFA or Conditional Access (sign-in reality), Conditional Access coverage of AI agents |

## Audit evidence and Executive report in the portal

*History › Audit evidence* sorts the open findings and accepted risks across all enabled modules (Endpoint, Agents, Access, Licensing, Office preview, Purview DLP preview and Change digest) by ISO/IEC 27001:2022 Annex A and NIS2 Article 21(2) / BSIG § 30 controls. The page can be printed or saved as PDF; the second table exports as CSV for the audit file.

*History › Executive report* condenses the same snapshot into a management-ready PDF/CSV briefing with severity KPIs, ISO 27001 / NIS2 readiness bars, optional customer and author headers, and the top 5 priority findings with remediation actions.

The mapping ships in `config/control-mapping.json` (finding category → control). To adjust it, put your own
`control-mapping.json` into the `config` container of the storage account – same mechanism as the
[baseline](baseline.md).

It is a mapping aid: it shows which findings are relevant evidence for a control, not that a control is fulfilled.

## NIST Cybersecurity Framework 2.0

| Function / Category | How Gapsio helps |
|---|---|
| **GV.OC / GV.RM** Organisational context, risk management | Findings with severity provide a prioritised, repeatable input to the risk register |
| **ID.AM-01/02** Hardware and software inventory | Onboarded devices, missing devices, third-party security software inventory |
| **ID.RA** Risk assessment | Finding categories (Coverage, Configuration, Health, Licensing, Access) with trend over time |
| **PR.AA-05** Access permissions and authorisations | Privileged roles, PIM eligibility, permanent assignments |
| **PR.PS-01** Configuration management practices | Baseline comparison and drift history |
| **PR.PS-05** Prevent installation/execution of unauthorised software | ASR rules and AV mode as part of the baseline |
| **DE.CM-01/09** Monitoring of networks and computing hardware | Sensor health, devices not reporting, passive-mode AV |
| **DE.AE** Adverse event analysis | Not covered – Gapsio does not process alerts or incidents |
| **RS / RC** Respond / Recover | Not covered |

## SOC 2 – Trust Services Criteria (Security)

| Criteria | How Gapsio helps |
|---|---|
| CC6.1 Logical access security | Privileged role inventory, PIM coverage (Access) |
| CC6.6 Protection against threats from outside system boundaries | Endpoint protection coverage, AV mode, EDR onboarding |
| CC6.8 Prevention/detection of unauthorised or malicious software | Baseline comparison, ASR rules, third-party AV/EDR detection |
| CC7.1 Detection of configuration changes and vulnerabilities | Change history, baseline drift |
| CC7.2 Monitoring of system components for anomalies | Sensor health and inactive devices |
| CC8.1 Change management | Setting changes recorded with date; Gapsio itself updates only via explicit `Update-Gapsio` |

## GDPR / data protection

Gapsio processes personal data (user principal names, device names, role assignments). The design decisions that support the data-protection principles are:

| Principle (Art. 5) / Obligation | How Gapsio addresses it |
|---|---|
| Purpose limitation | Read-only collection, fixed set of Graph/Defender queries per module; no alert or content data |
| Data minimisation | Only the attributes needed for a finding are stored. `GAPSIO_LICENSING_DETAIL=aggregate` pseudonymises UPNs in the licensing snapshot; the Community edition masks names in exports |
| Storage limitation | `GAPSIO_SNAPSHOT_RETENTION_DAYS` and `GAPSIO_CHANGE_RETENTION_DAYS` (default 365) enforced by a storage lifecycle rule |
| Integrity and confidentiality | Snapshots are stored in your own Azure subscription; Entra ID sign-in with role-based portal access; no vendor telemetry. Optional webhooks send finding data to the configured destination; the optional assistant sends context to the configured Azure OpenAI deployment. Microsoft API processing regions are governed by Microsoft services, not Gapsio |
| Accountability (Art. 5(2), Art. 30) | Portal access log; this page and [Architecture and data protection](security.md) as input to the record of processing activities |
| Data protection by design (Art. 25) | Optional modules are off by default; permissions are granted per feature ([Features and permissions](permissions.md)) |
| Security of processing (Art. 32) | See [Security review](trust.md) |

A short description of the processing for your record of processing activities is in [Architecture and data protection](security.md).

## Readiness checklist

Use this before an audit to make sure the evidence is complete:

- [ ] All modules that are in scope are enabled and have collected within the last 24 hours (Portal → Overview shows the collection timestamp).
- [ ] Snapshot and change retention cover the audit period (`GAPSIO_SNAPSHOT_RETENTION_DAYS`, `GAPSIO_CHANGE_RETENTION_DAYS`).
- [ ] If Purview DLP preview is in scope, dated exports are archived separately; its latest-only snapshot is not covered by snapshot WORM retention.
- [ ] The Defender Antivirus baseline has been reviewed and deviations are either fixed or documented ([Customising the baseline](baseline.md)).
- [ ] High findings have an owner and a due date outside Gapsio (ticketing system).
- [ ] Device exclusions for devices that must not be onboarded (e.g. lab systems) are documented.
- [ ] If the Licensing module is used, the observation window and the devices-per-user value match the licence terms you have agreed with Microsoft.
- [ ] Portal roles follow [Separation of duties](separation-of-duties.md); the admin role is limited.
- [ ] Export of findings and the device list has been produced and archived with a date.
- [ ] Known gaps are stated explicitly ([Known limitations](limitations.md)) – auditors prefer a documented gap to an undocumented assumption.

## Not in scope

Gapsio does not provide: alert or incident handling, vulnerability scoring, data loss prevention, identity protection signals, backup or recovery evidence, or legal advice on licensing. For those, use the respective Microsoft Defender XDR, Purview and Entra workloads.
