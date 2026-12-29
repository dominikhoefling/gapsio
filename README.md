# Gapsio

[![CI](https://github.com/dominikhoefling/gapsio/actions/workflows/ci.yml/badge.svg)](https://github.com/dominikhoefling/gapsio/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dominikhoefling/gapsio?display_name=tag&sort=semver)](https://github.com/dominikhoefling/gapsio/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-teal.svg)](LICENSE)
[![Website](https://img.shields.io/badge/gapsio.cloud-docs%20%26%20demo-0b6e82)](https://gapsio.cloud)

**Configured isn't protected.** Gapsio shows where protection in Microsoft Defender and for AI agents **actually** has
gaps – not just what is configured. Tools like Maester test what you set in the tenant; Gapsio measures what is in
effect on the device: exclusions from every source, ASR rules in their effective mode, the Defender Antivirus baseline
with drift, Conditional Access coverage for AI agents and the real permission paths into Defender XDR.

It runs entirely in your own Azure subscription (self-hosted): no data leaves your tenant, no secrets, no
storage keys, read-only permissions only – granted per feature. Open source (MIT); the
[Enterprise key](https://gapsio.cloud/#pricing) lifts the 10-row display limit and adds governance – every check
stays free, see the [open-core promise](docs/manifesto.md).

**Documentation:** [gapsio.cloud/docs](https://gapsio.cloud/docs/) · **Interactive live demo:** [gapsio.cloud/docs/demo](https://gapsio.cloud/docs/demo/) · **Website & pricing:** [gapsio.cloud](https://gapsio.cloud)

## What it shows

- **Endpoint** – exclusions from every source for Windows, macOS and Linux (Intune, local on devices, allow indicators),
  exclusions that also blind EDR, ASR rules per device and device group, MDAV baseline with drift, combined findings,
  a page per device, Defender coverage gaps and exclusions without any activity in 30 days, update channels and
  devices that are unhealthy on several fronts, and exploitable CVEs (Defender Vulnerability Management) on devices whose
  protection is weakened or that face the internet
- **Beyond configuration** – policy conflicts across the fleet (the same setting reaching a device with different
  values), USB storage in use without device control, what can be verified of the attack disruption prerequisites,
  and custom detection rules that Defender switched off (optional feature `Detections`)
- **Audit evidence & Executive report** – open findings and accepted risks mapped to ISO/IEC 27001:2022 and NIS2 Art. 21(2)(a)/(b)/(d)/(e)/(f)/(g)/(i)/(j) / BSIG § 30 controls, plus a printable management Executive Report (PDF/CSV) and an optional weekly report to Teams or a Power Automate e-mail flow
- **AI agents** – cloud agents (Entra Agent ID, Agent 365, Defender AgentsInfo) with blueprint, agent and agent user IDs
  and their Conditional Access coverage; local AI agents on endpoints with auto-approve, MCP servers and whether
  Defender's runtime protection against prompt injection is configured for their device; agents with standing
  privileged Entra roles, Entra Hard Deletion Protection, device code flow and Intune software compliance for local agents
- **Access** (optional) – Defender XDR unified RBAC: who holds which Defender role, how (direct, group, PIM eligible, access package), for which data sources – and whether it was ever used; plus *sign-in reality*: successful Entra sign-ins that Conditional Access should have stopped (legacy authentication, risky sign-ins, no MFA, no policy – Entra ID P2)
- **Licensing** (optional) – Defender for Endpoint licence indication: plans owned vs. users entitled vs. client devices actually onboarded and who uses them; servers listed separately
- **Office (all workloads)** (optional, `Office` / `OfficePreview`) – Defender for Office 365 across Exchange, Teams, SharePoint & OneDrive: threats in inboxes, allow bypasses, Safe Links workload gaps, risky attachments, outbound compromise signals, SharePoint/OneDrive malware exposure, click-to-alert chains, Email+Teams campaign domains and 400-day policy/anti-phish drift (still only `ThreatHunting.Read.All`)
- **Purview DLP readiness** (optional, `Purview` / `PurviewPreview`, private preview) – Endpoint DLP capable vs. silent devices, DLP rule overrides, sensitivity label downgrades, compliance role hygiene, and Defender XDR `BehaviorInfo` alert-tuning visibility
- **Change digest** (optional) – the tenant's message center posts about Defender, Intune, Entra and Purview, sorted by what needs action first; deadlines and major changes become findings you can assign
- **Tenant baseline** (optional) – Entra ID checks from the CIS Microsoft 365 Foundations Benchmark v5 and CISA SCuBA (legacy authentication, MFA, phishing-resistant MFA for admins, risk policies, device code flow, consent, guests, Global Administrators, authentication methods) as Pass/Fail/Unknown, plus Microsoft Secure Score with its trend and the controls whose points were claimed as *resolved through a third party* without verification
- **Third-party AV/EDR** – devices running CrowdStrike, SentinelOne & co. alongside an active Defender Antivirus
- **History** – dated snapshots and drift between runs, accepted risks with audit log, notifications to Teams, CSV export; portal in English and German
- **MSP fleet** (optional) – one installation for many customer tenants: read-only admin consent per customer, separate storage per tenant, a fleet overview and tenant switcher, still no secrets ([docs/msp.md](docs/msp.md))


## Quick start (Azure Cloud Shell, PowerShell)

Want a read-only snapshot first without deploying Azure resources? Run `./tools/Invoke-GapsioQuickAudit.ps1 -OpenReport`
from the extracted release zip (see [30-second Quick Audit](docs/quick-audit.md)).

```powershell
Invoke-WebRequest https://github.com/dominikhoefling/gapsio/releases/latest/download/gapsio.zip -OutFile gapsio.zip
Expand-Archive gapsio.zip -DestinationPath . -Force; cd gapsio
./setup/Install-Gapsio.ps1 -ShowPermissions                       # what will be granted
./setup/Install-Gapsio.ps1 -ResourceGroup rg-gapsio -Location westeurope
```

Prefer the Azure portal? [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fdominikhoefling%2Fgapsio%2Fmain%2Fdeploy%2Fazuredeploy.json)
creates the Azure resources; run `Install-Gapsio.ps1` afterwards for the Entra permissions – see
[Deploy to Azure button](docs/installation.md#deploy-to-azure-button).

Large organisations: the identity team can create the app registrations up front
(`setup/New-GapsioAppRegistrations.ps1`), the Azure team only attaches them – see
[separation of duties](docs/separation-of-duties.md).

## Updates

The portal shows when a new release is available. Gapsio never updates itself:

```powershell
./setup/Update-Gapsio.ps1 -ResourceGroup rg-gapsio
```

Checksums are verified, new permissions and template changes are reported before anything changes – see [updates](docs/updates.md).

## Development

```powershell
pwsh ./tests/Test-Gapsio.ps1          # tests, no Azure needed
pwsh ./build/New-GapsioDemo.ps1       # portal offline with sample data: dist/demo/index.html
pwsh ./build/New-GapsioRelease.ps1    # release assets: dist/release
```

Releases are published by tagging (`git tag v0.4.0 && git push origin v0.4.0`) – see [development](docs/development.md).
Security issues: please report privately, see [SECURITY.md](SECURITY.md). Changes: [CHANGELOG.md](CHANGELOG.md).
Security review (threat model, data flows, SBOM): [docs/trust.md](docs/trust.md). Licence: [docs/licensing.md](docs/licensing.md). Support: [SUPPORT.md](SUPPORT.md).

## Contributing and licence

Contributions are welcome – see [CONTRIBUTING.md](CONTRIBUTING.md) (DCO, no CLA) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Working with an AI coding agent? Point it at [AGENTS.md](AGENTS.md).

Gapsio is released under the [MIT License](LICENSE). "Gapsio" and the logo are trademarks of Dominik Hoefling;
Microsoft, Microsoft Defender, Entra and Intune are trademarks of the Microsoft group of companies. Gapsio is an
independent project and not affiliated with Microsoft.
