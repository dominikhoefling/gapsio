# Changelog

All notable changes to Gapsio are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and Gapsio uses [Semantic Versioning](https://semver.org/): a new **minor** version can add features and permissions,
a **patch** version only fixes bugs. Update with `./setup/Update-Gapsio.ps1 -ResourceGroup <resource group>`.

## [Unreleased]

## [0.18.0] – 2026-12-29

Adds a zero-deployment, read-only 30-second Quick Audit script (`tools/Invoke-GapsioQuickAudit.ps1`) that runs locally or in Azure Cloud Shell using an existing `az login` session and writes a self-contained EN/DE HTML report. No new permissions required.

### Added
- **Zero-deployment Quick Audit (`tools/Invoke-GapsioQuickAudit.ps1`, `docs/quick-audit.md`, `build/New-GapsioRelease.ps1`)**: read-only Microsoft Graph audit script with zero Azure deployment, zero app registration and zero third-party modules. Checks Intune Defender exclusions & `DisableLocalAdminMerge`, ASR rules in Audit/Off mode, Conditional Access gaps (Device Code Flow, Legacy Auth, phishing-resistant MFA for admins, report-only policies, missing break-glass exclusions), standing Global/Security Administrators, and optional Advanced Hunting signals (Tamper Protection, Passive mode, ClickFix platform `< 4.18.2608`, MDO inbox threats, Purview `BehaviorInfo` alert tuning). Gracefully marks missing permissions as `skipped`. Shipped inside `gapsio.zip` under `tools/` and documented on `docs/quick-audit.md`.

## [0.17.0] – 2026-12-26

Adds six features: exploitable vulnerabilities (CVEs) correlated with the device's protection, sign-in reality stage 2 (device code flow and privileged sign-ins without phishing-resistant MFA), a weekly management report to Teams or Power Automate, the optional tenant baseline (CIS/CISA SCuBA Entra ID checks and Microsoft Secure Score), the opt-in Office policy baseline (EOP/Defender for Office 365 against Microsoft Standard/Strict) and the MSP fleet (many customer tenants, one installation). **New permissions only if you turn on the new features:** `Tenant` (`Policy.Read.All`, `RoleManagement.Read.Directory`, `SecurityEvents.Read.All`) and `OfficePolicies` (`Exchange.ManageAsApp` plus the read-only Entra role Global Reader). Existing installations keep their permissions; `Update-Gapsio.ps1` adds the new timers `CollectTenant` and `SendReport` (both do nothing until enabled).

### Added
- **Endpoint – exploitable vulnerabilities (`Endpoint.ps1`, `www/app.js`)**: CVEs from Defender Vulnerability Management (Advanced Hunting `DeviceTvmSoftwareVulnerabilities` + `DeviceTvmSoftwareVulnerabilitiesKB`, feature `Hunting`) correlated with the protection state Gapsio found per device (Tamper Protection, antivirus/real-time, passive mode, EDR in block mode, cloud protection, ASR below target, high-risk local exclusions) and internet exposure. Transparent priority score; High finding for an exploit on a weakened or internet-facing device, Medium for an exploitable CVE unpatched for `GAPSIO_CVE_AGE_DAYS` (30) days; new category *Vulnerability* mapped to ISO/IEC 27001:2022 A.8.8 and NIS2 Art. 21(2)(e). New portal view *Endpoint → Exploitable vulnerabilities* with CSV export and the device's CVEs on the device page; settings `GAPSIO_CVE_LIMIT`, `GAPSIO_CVE_AGE_DAYS`, `GAPSIO_CVE_FINDINGS`. Without the tables the view shows *not available* and the run carries a notice. No new permissions.
- **Access – sign-in reality, stage 2 (`Access.ps1`, `www/app.js`)**: reads the Entra sign-in logs (Graph beta `auditLogs/signIns`, existing `AuditLog.Read.All`, Entra ID P1). Privileged now means an active, tenant-wide assignment of one of 15 highly privileged Entra roles (directly or via role-assignable group; sign-in reality only, the unified RBAC bypass list is unchanged). New findings: device code flow (High per privileged account, Medium aggregated) and privileged accounts signing in without phishing-resistant MFA (High per account). New portal table *Privileged accounts: how they really sign in*, new pattern *Device code flow*, snapshot collection `privilegedMethods` in the change history. Without P1 the run shows one notice and the state *unknown*. No new permissions.
- **Weekly report (`Report.ps1`, `SendReport`, `Api/run.ps1`, `www/app.js`)**: optional management summary sent on a schedule (`GAPSIO_REPORT_SCHEDULE`, default Monday 06:30 UTC) to a Teams workflow or Power Automate flow (`GAPSIO_REPORT_WEBHOOK`, https or `notify` for the notification webhook; `GAPSIO_REPORT_LANG` en/de; install parameters `-ReportWebhookUrl`, `-ReportLanguage`). Open findings by severity now and 7 days ago, new and resolved findings, the top five open High/Critical findings with assignee, expiring and expired risk acceptances, unassigned High/Critical findings, modules that have not run for more than 48 hours, run notices, licence and update status. Adaptive Card 1.4 plus a plain `gapsioReport` object, kept below the Teams size limit; sent at most once within 20 hours; the last result is stored in `state/report-last.json`. Community edition: counts only. New portal page *Settings → Weekly report* with status, preview and a test send (admins). No new permissions.
- **Tenant baseline – new optional module `tenant` (`Tenant.ps1`, `CollectTenant`, `www/app.js`)**: 19 read-only Entra ID checks from the CIS Microsoft 365 Foundations Benchmark v5.0.0 and the CISA SCuBA Entra ID baseline (legacy authentication, MFA for all users and administrators, phishing-resistant MFA for administrators, risk policies, device code flow, user consent and admin consent workflow, app registration, tenant and security group creation, guest access and invitations, number of Global Administrators, Microsoft Authenticator, SMS/voice, report suspicious activity) with stable check IDs, references, evidence and Pass/Fail/Unknown – Unknown when a source cannot be read, never Pass. Report-only and disabled Conditional Access policies do not count. Microsoft Secure Score with 30-day trend, comparison averages and the open actions with the most points; controls marked *resolved through third party* (points without verification) give a Medium finding, *risk accepted* a Low one. Failed checks become *Baseline* findings mapped to ISO/IEC 27001:2022 A.5.15, A.5.17 (new) and A.8.5 and NIS2 Art. 21(2)(i) and (j). New portal view *Tenant baseline*, API route `tenant`, schedule `GAPSIO_SCHEDULE_TENANT` (daily 04:35 UTC). New feature `Tenant` (off by default) with `Policy.Read.All`, `RoleManagement.Read.Directory` and `SecurityEvents.Read.All`.
- **Office – policy baseline (`OfficeMdoBaseline.ps1`, `www/app.js`)**: opt-in (feature `OfficePolicies`, flag `exo`): reads EOP and Defender for Office 365 policies with read-only `Get-` cmdlets through the Exchange Online admin API and compares them with Microsoft's Standard/Strict recommendations (`config/mdo-baseline.json`); findings for mail flow rules with SCL -1, automatic forwarding, DKIM, mailbox auditing and policies that cover no one; new page *Policy baseline* with drift tracking. New permission (only with the feature): `Exchange.ManageAsApp` plus the read-only Entra role Global Reader.
- **MSP fleet – many tenants, one installation (`Core.ps1`, `Api/run.ps1`, `RunOnDemand`, `Collect*`, `www/app.js`, `setup/Add-GapsioTenant.ps1`, `deploy/main.bicep`)**: partners read several customer tenants with one installation. The data-access app becomes multi-tenant (still no secret: the managed identity signs in with its federated credential), each customer gives read-only admin consent to the permissions of the selected features, and data is stored separately under `state|snapshots/tenants/<tenant-id>/`. Every collection timer queues one run per customer tenant; the portal gets a **Fleet** view (open findings by severity, last run, stale modules, licence per tenant, *Run all tenants*) and a tenant switcher for `Gapsio.Admin` users (header `X-Gapsio-Tenant`, validated against `GAPSIO_TENANTS` on every request). Notifications and the weekly report name the tenant (one report per customer tenant). New app settings `GAPSIO_TENANTS`, `GAPSIO_TENANT_NAME`, `GAPSIO_FLEET_STALE_HOURS` (kept by `Install-Gapsio.ps1`), new setup script `Add-GapsioTenant.ps1` (add/remove, consent link, `-ConsentOnly` for the customer's administrator). No new permissions; see the MSP fleet page of the documentation.

## [0.16.0] – 2026-12-25

Adds *sign-in reality* to the access module – Conditional Access checked against successful Entra sign-ins – and fixes lost updates when two administrators save exceptions or assignments at the same time and CSV formula injection in portal exports. No new permissions required (sign-in reality uses the existing feature `Hunting` and needs Entra ID P2).

### Added
- **Access – sign-in reality (`Access.ps1`, `www/app.js`)**: checks Conditional Access against successful Entra sign-ins of the last 30 days (Advanced Hunting `EntraIdSignInEvents`, feature `Hunting`, Entra ID P2). Reports legacy authentication, risky sign-ins that were let through, interactive sign-ins without any Conditional Access policy and sign-ins without MFA from devices that are not compliant. Privileged accounts (Global/Security Administrator, Security Operator) get a High finding each. New finding category *Sign-in*, new portal section *Access → Sign-in reality*, mapped to ISO/IEC 27001:2022 A.8.5 (new) and A.5.15 and NIS2 Art. 21(2)(j). No new permissions.

### Fixed
- **Exceptions, assignments and audit log – lost updates (`Core.ps1`)**: two administrators saving at the same time could overwrite each other's risk acceptance, assignment or audit-log entry (read-modify-write without concurrency control). Writes now use the blob ETag (`If-Match`, `If-None-Match: *` for a new list) and retry on a conflict (HTTP 412/409) with the fresh list via the new `Update-GapsioBlobList`. A read error still stops the write.
- **Portal – CSV injection (`www/app.js`)**: CSV exports prefix cells that start with `=`, `+`, `-`, `@`, tab or carriage return with an apostrophe, so tenant-controlled text (device, app, user or policy names) cannot run as a formula in Excel. Plain numbers such as `-3` stay numbers; cells with a carriage return are quoted.

## [0.15.0] – 2026-12-25

Adds the self-service 14-day `Trial` licence plan (no grace period after expiry), the `Purview` setup alias, a `?lang=en|de` portal override, a Deploy to Azure button and documentation, SEO and pricing fixes (net prices plus gross prices incl. 19% German VAT). No new permissions required.

### Added
- **Setup – `Purview` feature alias (`setup/GapsioSetup.ps1`)**: `-Features …,Purview` maps cleanly to `PurviewPreview` alongside `-Features …,Office` (`OfficePreview`).
- **Portal – `?lang=en|de` URL override (`www/app.js`)**: accepts `?lang=en` or `?lang=de` on initial load (taking precedence over `localStorage` and browser language) so language-specific links open the portal and public demo in the matching language.
- **Portal – Overview & Findings coverage (`www/app.js`)**: unified the top Ward-line open finding counts across all enabled modules (`endpoint`, `agents`, `access`, `licensing`, `officepreview`, `purviewpreview`, `digest`), added Office 365 (MDO) and Purview DLP summary cards on `#/overview`, included Purview findings in `#/findings`, and added a bilingual navigation banner in the public demo (`dist/demo`).
- **Docs & SEO (`mkdocs.yml`, `overrides/main.html`, `docs/**`, `New-GapsioDemo.ps1`, `docs.yml`)**: added unique search-intent `<title>` and `<meta name="description">` metadata across all 26 documentation pages and the public demo, Open Graph / Twitter Cards with `assets/social-preview.png`, Schema.org JSON-LD (`SoftwareApplication`, `FAQPage`, `TechArticle`), `robots.txt`, `llms.txt`, and live-demo inclusion in `sitemap.xml`.
- **Licence – `Trial` plan (`License.ps1`, `www/app.js`, `build/New-GapsioLicense.ps1`)**: 14-day trial keys issued self-service on gapsio.cloud (one per tenant, email domain verified in the tenant) use the plan `Trial` with a 7-day notice and no grace period after expiry; the portal shows "Trial / Testversion". Documented in `docs/licensing.md`.
- **Docs – Deploy to Azure button (`README.md`, `docs/installation.md`)**: a working button for the ARM template (`deploy/azuredeploy.json` on `main`), with the release `packageUri` and the required `Install-Gapsio.ps1` follow-up for the Entra steps.

### Fixed
- **Docs – gross prices (`docs/licensing.md`, `docs/manifesto.md`)**: prices also shown including 19% German VAT (€117.81 per month / €1,178.10 per year) for consumers; other EU countries pay their local rate at checkout.
- **Docs – prices excl. VAT (`docs/licensing.md`, `docs/manifesto.md`)**: all prices are net; VAT/reverse charge is added at checkout. The docs JSON-LD (`overrides/main.html`) listed Enterprise at €59 – now €99/month and €990/year, flagged `valueAddedTaxIncluded: false`. Corrected the licence signature algorithm in the `licensing.md` description (ECDSA P-256, not Ed25519).
- **Docs – pricing & purchase (`docs/manifesto.md`, `docs/licensing.md`, `docs/getting-started.md`)**: corrected the Enterprise price to €99 per month / €990 per year, added a "Getting a licence key" section (checkout, key delivery, invoice, lost key, money-back) and set expectations for first-run time, Community edition and Azure cost in the quick start.
- **PR #34 review follow-up**: assistant MCP links now open `#/agents?tab=mcp`; Overview retains enabled-module load errors, shows per-module notices and qualifies partial totals without a green all-clear. Removed the impossible Purview demo behavior finding and ineffective `/docs/robots.txt` (the origin-root file already lists the docs sitemap). Corrected Purview latest-only evidence/WORM claims and qualified optional webhook, Azure OpenAI and Microsoft API data flows in docs, structured FAQ and assistant knowledge.
- **Purview DLP – deterministic finding keys (`PurviewPreview.ps1`)**: Purview findings now emit stable `key`, `fp`, `label`, `state`, and `subject` properties via `New-GapsioFinding -StableKey` so they participate in `#/findings`, risk acceptances, assignments, ISO 27001 / NIS2 Audit Evidence, and Executive Reports.
- **Compliance mapping (`control-mapping.json`)**: mapped `licensing:Licensing` to ISO/IEC 27001:2022 `A.5.9` and NIS2 Art. 21(2)**(i)** alongside `A.5.32`.
- **Assistant (`Assistant.ps1`)**: stripped YAML frontmatter from synced Markdown knowledge documents before RAG chunking and registered the Agents MCP tab and Purview sub-views in `$script:GapsioAssistantViews`.
- **Portal & docs polish**: fixed broken licence pricing anchor (`https://gapsio.cloud/#pricing`), unauthenticated fallback HTML `lang="en"`, broken Markdown table in `docs/installation.md`, and outdated module/view tables in `docs/portal.md`, `docs/security.md`, `docs/compliance.md`, `docs/limitations.md`, and `docs/development.md`.

## [0.14.0] – 2026-12-10

Promotes the all-workloads Defender for Office 365 module to **GA** and adds Defender XDR `BehaviorInfo` support for Purview Endpoint DLP. No new permissions required.

### Added
- **Setup – `Office` feature alias (`setup/GapsioSetup.ps1`)**: `-Features …,Office` maps cleanly to `OfficePreview` while keeping existing installations and snapshots backward compatible.
- **Purview DLP – `BehaviorInfo` & `BehaviorEntities` probes (`PurviewPreview.ps1`)**: collects `dlp_behaviors` and `dlp_behaviors_daily` alongside `AlertInfo` (October 2026 Defender XDR built-in alert tuning routes DLP signals into behaviors instead of alerts), raises an informational finding `purview.dlp_alert_tuning_behaviors` when alerts are suppressed, and links to the zero-upload Endpoint DLP Browser Analyzer (`gapsio.cloud/tools/dlp-analyzer`).

### Changed
- **Office – promoted to GA**: removed the *private preview* labels from portal Office views, installer help, and module documentation while keeping `officepreview` / `OfficePreview` stable under the hood.

## [0.13.0] – 2026-12-10

Defender for Office 365 **All-Workloads** release (Exchange Online, Microsoft Teams, SharePoint Online, OneDrive for Business & cross-workload XDR correlation). Zero new permissions – uses the existing read-only `ThreatHunting.Read.All` grant (`OfficePreview`, snapshot schema `6`).

### Added
- **Office – SharePoint Online, OneDrive & Teams malware exposure (`spo_malware`, `spo_malware_files`)**: reads `FileMalwareDetected` from `CloudAppEvents`, correlates by `ObjectId` with `FileDownloaded`, `FileSyncDownloadedFull` and link-sharing events (`AnonymousLinkCreated`, `SecureLinkCreated`, `SharingSet`), and raises a High finding when malicious collaboration files were downloaded or shared (Medium otherwise).
- **Office – delivered high-risk attachments (`email_risky_attachments`, `email_risky_attachments_top`)**: joins `EmailAttachmentInfo` with delivered inbound `EmailEvents` and flags executable, HTML/SVG lure, ISO/LNK/OneNote, script and macro-enabled Office attachments that reached mailboxes.
- **Office – outbound compromise signals (`outbound_threats`, `outbound_threat_senders`)**: checks `EmailDirection == "Outbound"` in `EmailEvents` for internal senders sending phishing, malware or delivered spam.
- **Office – cross-workload click-to-alert chains (`click_then_endpoint`, `click_then_endpoint_list`)**: correlates risky `UrlClickEvents` (click-through or allowed threat URLs) by `AccountUpn` with High/Medium `AlertInfo`/`AlertEvidence` alerts occurring within 24 hours.
- **Office – cross-workload email + Teams campaigns (`url_cross_workload`)**: identifies threat URL domains observed across both `EmailUrlInfo` (inbound mail) and `MessageUrlInfo` (Teams).
- **Office – Safe Links workload coverage gaps**: flags missing Safe Links click telemetry for `Teams` (Medium, when Teams messages exist) and `Office` apps (Low) while `Email` records Safe Links clicks.
- **Portal – new view `SharePoint & cross-workload` (`#/officeworkloads`)**: KPIs and searchable tables for malicious SharePoint/OneDrive files, click-to-alert chains, Email+Teams domains, outbound threat senders and risky attachments, plus updated KPI links on the Office overview and assistant view registration.
- **Compliance mapping (`control-mapping.json`)**: added `officepreview:Office` to ISO/IEC 27001:2022 `A.5.23` and `A.8.16` and NIS2 Art. 21(2)**(b)** (alongside `A.8.7`, NIS2 `(d)` and `(g)`).

## [0.12.0] – 2026-12-10

Major post-Ignite 2026, compliance & reporting release. Read-only Graph permission `DeviceManagementRBAC.Read.All`
added to `Core` for Intune Multi Admin Approval checks (existing tenants without this permission skip the MAA check cleanly).

### Added
- **Portal – Executive report (`History › Executive report`)**: management-ready summary with severity KPIs, ISO/IEC 27001:2022 and NIS2 Art. 21(2) / BSIG § 30 readiness progress bars, optional customer/author branding for consultants and MSPs, top-5 priority actions, module coverage and print/PDF + CSV export.
- **Endpoint – ClickFix clipboard protection readiness**: flags active Windows clients running Defender platform versions below `4.18.2608` (required for `DefenderSessionHelper.exe`).
- **Endpoint – Windows Server central management**: flags onboarded Windows Servers managed outside Intune Server Management (preview) or Defender Security Settings Management.
- **Endpoint – Intune Multi Admin Approval (MAA)**: reads `deviceManagement/operationApprovalPolicies` (`DeviceManagementRBAC.Read.All`) and flags when no policy protects security, configuration or role changes.
- **Agents – Entra ID Hard Deletion Protection (public preview)**: checks `isHardDeleteProtectionEnabled` on enabled cloud agent identities so critical agents cannot be permanently purged within the 7-day window.
- **Compliance mapping (`control-mapping.json`)**: added NIS2 Art. 21(2)**(a)** (risk analysis & information system security) and **(d)** (supply chain security incl. MCP servers & local AI agents) plus BSIG § 30 references.
- **News agent (`tools/Get-GapsioNews.ps1`)**: added Microsoft Security Exposure Management *What's new* source and post-Ignite 2026 hint keywords (`ClickFix`, `SessionHelper`, `Hard Deletion`, `Execution Container` / `MXC`, `Vulnerability Shielding`, `Multi Admin Approval`, `Windows Server`).
- **Agents – Ignite 2026 / Agent 365 depth** (optional feature `AgentsDeep` for deep Graph signals; base views need no new permissions):
  - **Dynamic agent risk** (`identityProtection/riskyAgents`): flags risky agents and raises a Critical/High finding when no enabled Conditional Access policy enforces controls for that risk level.
  - **Agent permission blast radius**: reads `appRoleAssignments` and `oauth2PermissionGrants` of agent identities and flags high-risk write/admin permissions (elevated to High when combined with missing CA or zero guardrails).
  - **Custom security attribute evaluation**: resolves `customSecurityAttributes` on `agentIdentity` to evaluate Conditional Access `agentIdServicePrincipalFilter` rules instead of leaving them *Unclear*.
  - **Inactive enabled agents**: tracks agent sign-in activity across runs (`state/agent-activity.json`) and flags enabled agents inactive for more than `GAPSIO_AGENT_INACTIVE_DAYS` (default 60) days.
  - **Local agents with Entra Agent ID & 3rd-party platform classification**: matches Entra-backed local agents (e.g. GitHub Copilot CLI, Claude Code) to both their endpoint device and Conditional Access coverage, flags supported local agents without Entra Agent ID in Entra-Agent-ID tenants, and classifies cloud agents into Microsoft vs. third-party ecosystems.
  - **Aggregated MCP & Tools view** (*Agents › MCP & Tools*): central inventory of all MCP servers across cloud and local agents with agent/device counts and a High finding for remote MCP servers using unencrypted HTTP.
  - **AI network inspection & MXC readiness**: tracks `AiAgentNetworkInspection` and Intune Microsoft Execution Containers (MXC) policies on Windows devices alongside `AiAgentProtection`.
- **Purview DLP for AI agents**: new Advanced Hunting probe for Copilot/AI agent DLP events and a combined finding when devices running local AI agents report no Endpoint DLP activity.
- **Intune assignment filter awareness in policy conflicts**: reads `deviceManagement/assignmentFilters` (no new permission), eliminates false-positive conflicts between opposite include/exclude filters on the same filter ID, and flags remaining filtered conflicts in the portal and finding detail.
- **Agents – standing privileged Entra roles**: agent identities and agent users that hold a privileged directory role permanently (not activated just in time via PIM) are a Critical (Global/Privileged Role Administrator) or High finding; falls back to plain role assignments without Entra ID P2. No new permission (`RoleManagement.Read.Directory`, feature `Core`).
- **Agents – device code flow**: when local AI agents exist, a missing Conditional Access policy that blocks the device code flow is a Medium finding (Low when only report-only).
- **Agents – Intune software compliance (preview)**: Windows devices with local agents and no assigned software compliance policy (restricted software) are a Low finding; skipped with a notice when the preview endpoint is not available.
- **Agents – connected platforms**: third-party platforms connected through Agent 365 (Agentforce, Bedrock AgentCore, Vertex AI, Databricks, Snowflake, ServiceNow, SAP, UiPath …) are matched before Microsoft keywords.
- **Endpoint – effective update channel**: servers and high-value devices on the Beta/Preview channel (Medium) and pilot channels covering more than 25 % of the fleet (Low), from `AvPlatformRing`/`AvEngineRing`; the recommendation mentions the Defender *Preview features* page scoped by channel.
- **Endpoint – device health**: one aggregated *Fleet* finding for recently active devices that fail two or more health signals at once (sensor, real-time protection, signature/engine/platform currency).
- **Audit evidence mapping**: added `purviewpreview` (`purview`), `digest` (`ServiceChange`) and the new agent categories (`AgentRisk`, `AgentPermissions`, `McpServer`, `Combined`) to `control-mapping.json` for ISO/IEC 27001:2022 and NIS2 Art. 21(2).

### Changed
- **Linux**: memory scanning and tamper protection in audit mode are generally available (December 2026) – titles and texts no longer say *preview*; MDAV baseline version 2026.12.07.
- **Licensing**: Linux devices count as clients (not servers) when Defender reports a workstation, the OS names a desktop edition, or the device is enrolled in Intune – Defender for Endpoint supports Linux desktops.

### Fixed
- **Portal – Audit evidence (`History › Audit evidence`)**: load `purviewpreview` and `digest` snapshots alongside Endpoint, Agents, Access, Licensing and Office preview so ISO 27001 (`A.8.8`, `A.8.9`, `A.8.12`, `A.8.16`) and NIS2 (`(e)`, `(f)`, `(g)`) reflect Purview DLP and Change Digest findings.
- Maintainer tooling: the news agent (`tools/Get-GapsioNews.ps1`) printed `System.Xml.XmlElement` instead of the
  summary for every Microsoft Security blog post – that feed wraps its descriptions in CDATA. Feed fields are read as
  text now, and the "The post … appeared first on …" footer is dropped.

## [0.11.1] – 2026-11-20

Fixes for the change digest. No new permissions.

### Fixed
- **Change digest: only the oldest 100 posts of the message center were read.** The message center returns its
  posts oldest first and in pages; the request limited the list to the first 100 and so missed everything newer –
  in a tenant with more than 100 posts the digest showed no recent announcement and no recent deadline. All pages
  are read now. After the update the next run reports the posts that were missing as new.
- **Change digest: the sections of posts since mid-2026 were not recognised.** Microsoft renamed the headings of
  message center posts (*What and why*, *Rollout schedule*, *Impact on your organization*, *Action
  required/Recommendations*); such posts showed only the summary, and their findings did not quote what Microsoft
  asks for. Both layouts are read now.
- **Change digest: posts filed under another service were dropped.** Microsoft files posts about Agent 365 under
  *Microsoft 365 suite* and some posts about Intune and Defender under *Windows*. A post is now also kept when its
  title names a security product. Posts about Defender for Office 365, which Microsoft files under *Microsoft
  Defender XDR*, are listed under Office.

All three were found by checking the digest against the message center of a real tenant.

## [0.11.0] – 2026-11-18

From the weekly news digest. No new permissions.

### Added
- **Baseline check *Linux: memory scan enabled (preview)*** (Low). Defender for Endpoint on Linux can scan process
  memory for threats that never touch the disk; off by default. The check says clearly that it is a preview in the
  Insiders-slow channel and that Microsoft recommends the default unless its support advises otherwise – accept it
  where the performance impact is not acceptable. Not relevant in tenants without Linux devices.

### Changed
- The finding *Linux antivirus in audit mode* no longer says "(preview)": Microsoft made antivirus audit mode for
  Linux generally available in October 2026. Key and exceptions stay as they are; tamper protection in audit mode
  remains a preview.
- Maintainer tooling: the news agent (`tools/Get-GapsioNews.ps1`) also reads Intune, Entra, Purview and Defender for
  Office 365, the Microsoft Defender and Agent 365 blogs and the Microsoft Security blog. The Defender for Endpoint
  blog it read before was retired by Microsoft and had returned nothing since – a source without a result is now
  named in the digest. Roadmap entries are matched by the product in their title; event promotion and build numbers
  are left out.

## [0.10.0] – 2026-11-18

### Added
- **Change digest** (optional feature `Digest`, module `digest`): the message center posts of the tenant about
  Defender, Intune, Entra, Purview and Agent 365, sorted by what needs action first – with the deadline and
  Microsoft's own "what you need to do to prepare" section. No AI: the rating uses the fields Microsoft sets.
  Posts with a deadline, passed deadlines and major changes or retirements are findings, so they can be assigned,
  documented as handled and sent to Teams. New view *Microsoft changes › Change digest*, block on the overview,
  module in *Changes*. Runs daily at 04:05 UTC.
  New read-only permission **`ServiceMessage.Read.All`** (Microsoft Graph) – only when the feature is selected:
  `./setup/Install-Gapsio.ps1 … -Features …,Digest`.
- When the message center cannot be read, the digest keeps the posts of the last successful run and says since when,
  instead of reporting every post as removed and as new again.

### Fixed
- **Reload** in the portal did not refresh the Office and Purview views; they kept showing the data loaded first.
- Demo build: generic account names ("Admin", "System") were replaced by a pseudonym inside ordinary text.

## [0.9.0] – 2026-11-18

Microsoft Ignite 2026: Defender's runtime protection for local AI agents. No new permissions.

### Added
- **Runtime protection for local AI agents.** Defender for Endpoint can stop prompt injection in supported local
  agents (Claude Code, GitHub Copilot CLI …) – off by default. Gapsio now shows which mode the assigned policies set
  for each Windows device (block, audit, off, not configured, policy conflict): on the device page, per local agent
  in *Agents › Local agents* (with a filter) and in the snapshot.
- **Baseline check** *Runtime protection for local AI agents in block mode* (Windows, Medium).
- **Findings**: Windows devices that run local agents without the protection (High when an agent there runs actions
  without confirmation, otherwise Medium) and devices where it only audits (Low) – one finding per state with the
  devices, not one per agent.

### Fixed
- **Local agents were not matched to their device** when Defender reports it the way Microsoft documents it (Entra
  device ID and name instead of a Defender device ID). The combined finding *Local agent on a weakened device* then
  never appeared. The device is now found by Defender device ID, Entra device ID or name; the user falls back to
  domain and account name.

### Notes
- Configured, not effective: Defender does not report the effective value per device through Advanced Hunting yet, so
  a value set locally (`Set-MpPreference`) is not visible. The setting ID follows the Defender CSP and still has to be
  confirmed against a tenant that has such a policy.

## [0.8.6] – 2026-11-12

### Fixed
- **Community edition: every device could be read in full through the device search or a device page.** Each search
  showed its first 10 hits in clear, and `api/device` was not masked at all. Both now follow the device list: only the
  devices among its first 10 entries are shown in clear.

### Changed
- The portal assistant needs a licence. It summarises the whole tenant and cannot be limited to the first entries;
  without a key administrators see a note under *Settings › Licence* instead.

## [0.8.5] – 2026-11-12

Found in a code review of the whole product (API, storage handling, timers, assistant, update script, documentation).
No new permissions.

### Fixed
- **Devices view in fleets above 10,000 devices stayed empty.** The portal's server-side list sends `page` together
  with the search, and the API answered with the stored page instead of the search result.
- **Exceptions, assignments and their audit log could be overwritten by a failed read.** When reading the stored list
  failed for a moment, saving the next exception wrote a list with only that entry. A failed read now stops the write;
  the same applies to the local exclusion history and the Office policy histories (400 days).
- **The daily update check and the assistant's knowledge index only ran after *Collect now*.** The scheduled endpoint
  run skipped both; it now runs like a manual run (and is skipped when the endpoint module is not enabled).
- **Assistant: asking about a device whose name is also the start of other names** (WIN-01 next to WIN-010) answered
  "not found".
- **Every device showed up as "Changed" in every run** (and some findings too), although nothing had changed. The
  order of Advanced Hunting rows decided the order of the checks in the device state, which of two results for the
  same check won (EDR in block mode flipped between GOOD and N/A) and the order of names in findings; the signature
  age finding said "N days ago". Checks now merge by severity (BAD over GOOD over N/A), the state and all name lists
  are sorted, and the signature finding names the publication date. The first run after the update records one
  change per device for the new state format; after that only real changes appear.
- Connection resets and timeouts towards Azure Storage, Microsoft Graph and the Defender API are retried like HTTP 5xx.
- `Update-Gapsio.ps1` refuses a `SHA256SUMS` file that has no checksum for the package (instead of reporting
  "verified").

### Changed
- Documentation: all app settings are listed (assistant, licensing classification, other clouds, Purview preview),
  together with the six-hourly schedule of the preview modules and the files Gapsio keeps in storage.

## [0.8.4] – 2026-11-11

Found by opening every portal view with real tenant data in a browser and by running the collectors against an empty
tenant. No new permissions.

### Fixed
- **The text "null" appeared in the portal** – on every device page (below the protection checks), under the role
  chips of *Who can do what?*, in an assignment without a note and in the empty state for non-admins.
- **Agents: a finding without a name in tenants that have no agents** (*Cloud agent without Entra Agent ID:* followed
  by nothing).
- **Passive mode on macOS and Linux** was explained with Windows causes and ended in empty brackets. The finding now
  explains the enforcement level and how to change it.
- Changes: the Purview preview had a tab without a name and without content; it keeps no change history and has no
  tab any more.

### Changed
- A test scans the portal for values that the browser would show as "null" or "false".

## [0.8.3] – 2026-11-11

The portal assistant was reviewed end to end against a real tenant and a real model. No new permissions.

### Fixed
- **Doc search never returned anything by meaning.** The vector of the question was reduced to its first number, so
  every similarity was zero.
- **The MDAV baseline was missing from the knowledge index** (the checks were read under a wrong key). Every baseline
  check and the ASR rule list are now sections with rationale and fix.
- **Device records for the model were mostly empty** – the assistant asked for fields the snapshot does not have. It
  now gets the protection state, the failed checks and whether the device still reports.
- **The device a question names was cut off** at the end of an over-long context. Devices now come first and the
  findings fill the rest, whole lines only.
- **Dates read as the wrong day** (`11/02/2026`). Everything the model sees is `yyyy-MM-dd HH:mm UTC`.
- **A failed live query looked like "nothing found".** Each part of a live result is now the data or an error; an
  empty live result says that no device reported instead of implying healthy sensors.
- **Answers after a tool call were sometimes prose without links.** Every round asks for JSON; a cut-off or empty
  answer is handled.
- **Links to devices could be dead** (device name instead of ID, wrong route). They are checked against the snapshot.
- **`#/devices?q=NAME` did not search.** The device list now applies the search term of the link.
- Two doc copies the assistant searches were out of date; a test now keeps them identical to `docs/`.

### Changed
- The knowledge index covers the Office, Licensing and Purview modules, compliance, installation and updates, is
  built with the regular run instead of during the first question, is kept in memory, and falls back to keyword
  search when embedding fails.
- A failed attempt is no longer sent back to the model as part of the conversation.

## [0.8.2] – 2026-11-11

No new permissions.

### Fixed
- **Assistant: every direct answer failed** with *Cannot bind argument to parameter 'Name'*. A final answer of the
  model carries no tool calls, which the assistant took for one empty call.
- **Assistant: rate limit.** New installations create the chat deployment with 50,000 tokens per minute instead of
  10,000 – one question with tool calls needs 6,000 to 12,000. A rate limit is retried once when the service asks for
  a short wait; otherwise the message says what to do. Existing installations: raise the capacity with the command in
  *Operations › Notices after a run* (capacity is a rate limit, billing stays per token).
- Assistant: the Purview preview snapshot was never found (other blob name).

### Changed
- The assistant knows the newer portal views (policy conflicts, device control, attack disruption, detection rules,
  the Office pages, audit evidence) and can link to them; `search_findings` covers the Office module.

## [0.8.1] – 2026-11-11

No new permissions.

### Fixed
- **Agents: the Defender agent inventory (`AgentsInfo`) never loaded.** The table has other column names than the
  schema reference (`Name`, `Description`, `EntraAgentID`, `EntraBlueprintID`), so the query failed on every run with
  an HTTP 400 notice. Gapsio now reads the column list of the tenant's table and builds the query from the columns
  that exist; a column that exists under no known name gives an empty value and one notice.

### Changed
- Agents: a server error of the retired legacy Agent 365 registry is shown as *not available* instead of a notice on
  every run.

## [0.8.0] – 2026-11-10

### Added
- **Office preview: policy changes for all protection policies.** Every audited change to anti-spam, anti-malware,
  Safe Links, Safe Attachments, Tenant Allow/Block List, transport rules, quarantine policies, DKIM, Teams protection
  and advanced delivery – with who made it and the values set. Changes that set a weak value (ZAP off, an allow entry,
  click-through allowed, a rule disabled …) raise the finding *Policy changes weakened Defender for Office 365
  protection* (High). Gapsio keeps the changes for 400 days.
- **Office preview: quarantine.** Releases, release requests, denials and deletions, who released, and the finding
  *Messages with a phishing or malware verdict were released from quarantine* (Medium, High with malware).
- **Office preview: Teams protection.** Teams messages rated phishing or malware – blocked, delivered, removed by
  ZAP – with senders and URL domains, and the finding *Teams messages rated phishing or malware were delivered and
  not removed* (High).
- Checks whose hunting table does not exist in the tenant are shown as *not available* instead of failed.

No new permissions. The three additions use `ThreatHunting.Read.All`; quarantine and policy changes need the
Microsoft 365 connector of Defender for Cloud Apps, Teams needs Defender for Office 365 Plan 2.

## [0.7.1] – 2026-11-10

No new permissions.

### Changed
- **Devices that no longer report are labelled.** Defender keeps the last configuration assessment of a device that
  stopped reporting, so Gapsio listed it like a current device. Such devices now appear under *Coverage gaps* as
  *sensor inactive*, are labelled **not reporting** in the device list and on the device page, and their findings
  carry the label **last known state**. Severity is unchanged. Summary field `devicesNotReporting`.
- Attack disruption readiness says why the Sense agent version cannot be measured (Hunting off, no Windows devices,
  or none of them reported in the lookback).
- A hunting table that the tenant does not have (product or add-on not licensed) is reported as a short notice
  instead of the raw HTTP 400.

### Fixed
- **High-risk browser extensions were never found.** The query read a `DeviceName` column that
  `DeviceTvmBrowserExtensions` does not have, so it failed in every tenant that has the table. Device names now come
  from the device list.

## [0.7.0] – 2026-11-10

New optional feature `Detections` with one read-only permission (`CustomDetection.Read.All`); everything else in
this release works with the permissions you already granted. The Office preview module was rebuilt – its findings
change, see *Changed* and *Removed*. `Update-Gapsio.ps1` reports the permission only when
you add the feature.

### Added
- **Policy conflicts (Endpoint).** Settings that reach the same devices from two or more Intune policies with
  different values – fleet-wide, with the policies, the values and the number of devices. Finding *Policy conflict*
  (Medium). No extra permission.
- **Device control (Endpoint).** USB storage in use (30 days) versus the device control policies that reach those
  devices, with policy events. Finding *USB storage used without a device control policy* (Medium). No extra permission.
- **Attack disruption readiness (Endpoint).** What can be verified of the prerequisites of automatic attack
  disruption (Sense agent version for Contain User, coverage, Defender for Identity signals, disruption events) –
  and what Microsoft only shows in the portal, listed as *not measurable* with the place to check. No extra permission.
- **Custom detection rules (new optional feature `Detections`, Graph `CustomDetection.Read.All`).** Rules that
  Defender switched off automatically (High), failed, disabled and automatically acting rules; rule changes appear in
  the change history. Enable with `-Features …,Detections`.
- **Audit evidence (History).** Open findings and accepted risks by ISO/IEC 27001:2022 Annex A and NIS2 Art. 21(2)
  control; printable, CSV export. The mapping (`config/control-mapping.json`) can be replaced in the `config` container.
- **Access: held but not used.** New table per person and unified RBAC permission – *used*, *not used* or *not
  measurable* with the reason – and the finding *Defender permissions held but not used* (Medium/Low). *Not used* is
  only claimed when every source that can reveal the use was read; otherwise the permission is *not measurable*
  (e.g. feature `Audit` off, audit query still running). The page shows which usage sources were read.

### Changed
- **Office preview rebuilt on documented hunting columns.** The module now answers "what got through, and why":
  phishing and malware that is still in an inbox, threats an allow delivered (organisation-level and mailbox-level
  allows kept apart), Safe Links click-through and inbound mail that spoofs your own domains. The policy map shows
  which protection acted and what organisation-level and mailbox policies did.
- Office findings are regular findings now: they appear in the Findings list, can be assigned and accepted, count in
  the audit evidence, and every run is compared with the previous one (change history, notifications, run index).
  The snapshot is `state/officepreview-latest.json`; the earlier file is still read until the module has run once.
- Office: all texts are available in English and German.
- Portal sign-in fallback for missing `roles` claim now reads direct app-role assignments on the user object.
  Least-privilege mapping moved to the required `Core` feature with Graph `RoleManagement.Read.Directory`.
- Access: *last used* also counts recorded actions (response actions, alert triage, audit log), so people who act
  through the API are no longer reported as *never used*.
- Access: an empty *permissions actually used* table now says whether no source could be read or nothing was found.

### Removed
- Office checks that rested on misread or undocumented columns: *policy overlap*, *duplicate policy effects* and
  *precedence conflicts* (they treated `UserLevelPolicy` – the recipient's own mailbox policy – as an admin policy),
  *TABL/IOC inventory* (read a Microsoft Sentinel table that is not part of the Defender hunting schema), *ZAP blind
  spots* (counted every message without a post-delivery event), *encrypted attachments* (undocumented field), and the
  licensing finding in the Office module.

### Fixed
- **The nightly runs of the Office and Purview preview modules failed**: their timer functions called collectors the
  module did not export. Only *Collect now* worked. A test now checks every Function entry point.
- **A second click on *Collect now* queued a second run**: the two-minute debounce called a function the module did
  not export and silently did nothing.
- Office: a hunting query that failed was counted as "ok, no data". Failed checks are now shown as failed, raise no
  finding and leave their number empty.
- German texts of several findings and one installer message were cut off: typographic quotation marks inside a
  double-quoted PowerShell string end the string. All 18 places are fixed and a test guards against new ones.
- Access: antivirus scans and investigation packages count as *Alerts (manage)* (previously *Response* / *File
  collection*), as in Microsoft's permission reference.
- Access: an alert that is only assigned (status New) no longer counts as use by the assignee.
- Access: a failed read of the audit log records no longer looks like "no activity".
- Access: paging links of the Defender for Endpoint API are only followed to `https://*.microsoft.com`.
- Docs: the findings table on the Access page was split by an empty line.
- Security: paging links are checked for every Microsoft API call (Graph and Defender for Endpoint), not only in Access –
  a link to a host outside `https://*.microsoft.com` stops the read instead of receiving the bearer token.
- API: the device search page size is capped at 1,000; the Office and Purview preview routes answer 404 when the module
  is not enabled (as the other modules do).
- Portal: Office and Purview preview findings showed raw dictionary keys (`x.severity`, `x.detail` …) as column headers
  and the exclusions page title instead of "Finding"; the Office page labelled the collection time "Loading"; the header
  showed no data timestamp on the preview pages; cmdlet names in the anti-phish drift wrapped mid-word.
- Setup: `Update-Gapsio.ps1` and `Uninstall-Gapsio.ps1` also find installations without the `gapsio-component` tag
  (older installations: tag `wl-component`, or the only Function App tagged `product=Gapsio`); an update sets the tag.
- Demo: Office and Purview preview data (fictitious) and the Access module are part of the demo; display names now
  match the pseudonymised UPNs, and dictionary keys are pseudonymised as well.

## [0.6.0] – 2026-11-04

### Changed (breaking)
- **Product renamed to Gapsio.** App settings are now `GAPSIO_*` (previously `WL_*`), the on-demand queue is `gapsio-run`,
  Azure resource tags are `gapsio-component`, release assets are `gapsio.zip` / `gapsio-functionapp.zip`.
- **New licence signing key.** Licence keys now start with `GP1.` and licence IDs with `GP-`; keys issued for earlier
  versions are no longer accepted. Customers receive a new key by e-mail (or via *Resend licence* on gapsio.cloud).
- The portal admin app role is `Gapsio.Admin`.

### Added
- **Purview DLP preview module (optional, private preview)**: `-Features ...,PurviewPreview`
  enables `purviewpreview`. DLP licence coverage, Purview role holders, sensitivity labels
  and 12 Advanced Hunting probes. Portal group *Purview*. See docs/modules/purview-preview.md.
- **Office preview module (optional, private preview)**: `-Features Endpoint,Agents,OfficePreview` enables the `officepreview`
  module (`ThreatHunting.Read.All`). It collects anti-phish policy drift from Defender for Office 365 audit events (who changed
  which setting, direction *weakened*/*hardened*) and sets each change against phishing outcomes before and after
  (delivered vs. blocked, per policy, 400-day history). Portal: *Office preview*, *Phish drift* and *Policy map*.
  Findings `office.antiphish_weakened` (High) and `office.antiphish_delivery_up` (Medium).
- Installer writes `GAPSIO_MODULES` from the selected features; *Installation* lists which modules exist and how to add one.

### Changed
- Documentation is published at https://gapsio.cloud/docs/ (canonical); GitHub Pages remains as the build source.

## [0.5.0] – 2026-11-02

### Added
- **Gapsio Assistant (Enterprise, optional)**: install with `-Assistant` and Gapsio creates an Azure OpenAI resource
  (`gpt-4.1-mini` + `text-embedding-3-small`) **in your subscription**, keyless via managed identity. The portal gets a
  chat helper for admins that answers from your data with read-only tools: stored findings and devices of the last run,
  one device record, **live Microsoft Defender Advanced Hunting** (last seen, sensor health, alerts of the last 7 days,
  failed secure-configuration checks – when the *hunting* feature is enabled) and a semantic search over the Gapsio
  documentation and the MDAV baseline rationale. Every answer lists the tools used and the doc sections cited.
  Requires an Enterprise licence; Community installations see the entry point with an upgrade hint.
  New installer parameters: `-Assistant`, `-AssistantEndpoint`, `-AssistantDeployment`, `-AssistantEmbeddingDeployment`,
  `-AssistantLocation`. See *Installation › Optional: portal assistant*.
- **News agent**: `tools/Get-GapsioNews.ps1` collects new Defender for Endpoint / Agent 365 items (Microsoft Learn,
  Tech Community, Microsoft 365 roadmap) into a Markdown digest; implementation rules for confirmed items in `AGENTS.md`.
- GitHub social preview source (`.github/social-preview.html/.png`).
- **Inventory findings for Linux audit-mode previews**: Gapsio now flags assigned Linux policies that keep
  antivirus or tamper protection in *audit* mode (preview) as rollout hygiene findings.

### Changed
- ARM/Bicep template: new optional Azure OpenAI resources and role assignment (`Cognitive Services OpenAI User` for the
  runner identity) – only deployed with `enableAssistant=true`. No new Graph or Defender permissions.

### Fixed
- **Intune policy exclusions per device were always 0**: the policy platform (`Windows`) was compared with the
  Advanced Hunting OS product (`Windows11`, `WindowsServer2025`); both are now normalised to the platform family.
- **Coverage: onboarded hosts no longer appear as "discovered, can be onboarded"** – device discovery keeps its
  own record for up to 30 days after onboarding; those rows are now suppressed when an onboarded device with the
  same Entra device ID or host name exists.
- **"Collect now"** no longer queues a second run when clicked twice within two minutes (e.g. after a slow
  response on a cold Function host); the error toast shows the HTTP status.

### Removed
- Sponsor links (`FUNDING.yml`).

## [0.4.0] – 2026-11-02

First version published on GitHub.

### Added
- **Open-source release**: MIT `LICENSE` with trademark notice, `CONTRIBUTING.md` (DCO), `CODE_OF_CONDUCT.md`,
  `AGENTS.md` for AI coding agents, issue and pull-request templates, `CODEOWNERS` and the
  open-core promise (`docs/manifesto.md`) that documents what stays free.
- **Baseline 2026.10.31** – 21 new Windows checks: threat default actions never *Allow*, no `ThreatIdDefaultAction`
  overrides, brute-force protection and remote encryption protection in block mode, network protection protocol parsing
  (`Disable…Parsing`), inbound filtering, UDP inspection and DNS sinkhole, on-access protection, archive scanning, real-time
  scan direction, block at first sight, *Turn off Microsoft Defender Antivirus*, automatic server-role exclusions, scheduled
  scan never, signature check before scan, controlled folder access in block mode, SmartScreen for Windows and Edge (incl.
  no override). New check flag `weakeningOnly` (status *Default*): such settings are only reported when a policy actually
  weakens them.
- **Browser extensions**: one *Fleet* finding per extension that Vulnerability Management rates High/Critical
  (`DeviceTvmBrowserExtensions`, active installations), aggregated across devices with browsers and a device sample.
- **Device hygiene findings**: OS end of support (Windows, Windows Server, macOS n-2), no quick scan in 14 days / never a
  full scan (`AvScanResults`), standard vs. streamlined connectivity, WSL without the Defender plug-in, PsExec/WMI ASR rule
  blocking on ConfigMgr clients, threat default actions *Allow/NoAction* in the registry. The passive-mode finding explains
  missing third-party AV and missing EDR in block mode.
- **ASR telemetry**: audit/block events per rule (30 days) with top processes; rules without audit hits are reported as
  *ready for block mode*.
- **Intune integration** (feature `Coverage`, new permissions `DeviceManagementServiceConfig.Read.All`, `Policy.Read.All`):
  Defender connector state, platform toggles and heartbeat, device risk in compliance policies, Conditional Access requiring
  compliant devices.
- **Access module**: API apps with application permissions on the Defender for Endpoint API, the Defender XDR API and the
  Defender part of Microsoft Graph (credential type and lifetime, owners, external apps); Defender role groups without access
  review; PIM for Groups activation rules (new permissions `AccessReview.Read.All`, `RoleManagementPolicy.Read.AzureADGroup`).
- **Feature `Audit`** (optional, `AuditLogsQuery.Read.All`): Defender for Endpoint activity from the Purview unified audit log
  – offboarding package downloads, live response, portal setting changes.
- **Licensing**: SKUs are shown by product name (*Defender for Endpoint P1/P2*, *Microsoft 365 E5* …) with the part number
  as secondary text.
- **Licensing module (optional, Defender for Endpoint only)**: compares the MDE service plans a tenant owns (`subscribedSkus`),
  the users that hold such a plan (`assignedPlans`) and the client devices actually onboarded (Advanced Hunting, optional Intune
  mapping) and who uses them. New portal page *Licensing (MDE)* with SKUs, client devices (Licensed/Unlicensed/No user, confidence
  Intune/Logon), licensed users and a separate server list; findings for over-consumption, unlicensed clients, Plan-1-only devices,
  licensed users without a device and users over the five-device limit; caveats are shown on the page. Feature `Licensing`
  (permissions `Organization.Read.All`, `User.Read.All`), timer `CollectLicensing`, settings `GAPSIO_SCHEDULE_LICENSING`,
  `GAPSIO_LICENSING_DAYS`, `GAPSIO_LICENSING_DEVICES_PER_USER`, `GAPSIO_LICENSING_DETAIL` (`aggregate` pseudonymises UPNs).
- **Third-party AV/EDR**: `DeviceTvmSoftwareInventory` is queried for other AV/EDR vendors; devices show the products, a new
  device chart and filter `3pav:1`, a Medium finding per device where a third-party product runs alongside an active Defender
  Antivirus and an aggregated Low finding per tenant.
- **Compliance mapping** (`docs/compliance.md`): how Gapsio evidence maps to ISO 27001:2022 Annex A, NIST CSF 2.0, SOC 2 and
  GDPR, plus an audit readiness checklist.
- **Community edition without a licence key**: collection and storage are always complete, but without a valid licence the
  API serves every list (devices, findings, exclusions, agents, policies, entitlements, changes …) with only the first
  10 entries in clear; further entries are masked on the server (names, identifiers, users, paths and free text →
  `••••••••`, while severity, category, state, platform, numbers and dates stay so counts, filters and charts remain
  correct). Masked rows are blurred in the portal, cannot be opened and are left out of CSV exports. Summaries, charts,
  warnings and run history are complete. Expired licences keep the full view for a 30-day grace period. `api/me`
  reports `tier` and `communityRows` to every user. The public demo is unaffected.
- **Collapsible sidebar navigation**: modules are groups that fold (state remembered), the active group stays open, and
  below 860 px the sidebar becomes a drawer behind a menu button. The access module is labelled *Permissions (unified RBAC)*.
- **Large fleets (up to several hundred thousand devices)**: Advanced Hunting results above the 100,000-row limit are
  collected in hash shards with truncation notices and a per-minute call budget; device and coverage lists are stored in
  pages with a search index instead of inside the snapshot; the portal searches and filters devices on the server above
  10,000 devices (`api/devices`, `api/device`); identical per-device findings on more than `GAPSIO_FINDING_ROLLUP` devices are
  rolled up into one finding; the template deploys 4 GB instances (`instanceMemoryMB`).
- **Assignments and unlimited exceptions**: every finding and exclusion can be assigned to an Entra user, a security group, a distribution list or a manually typed e-mail address (people picker in the detail row, backed by `User.ReadBasic.All` and `GroupMember.Read.All`; falls back to manual e-mail when the directory is not readable). Assigned items stay open, show the assignee in the findings list (with a filter) and in notifications (`gapsio.findings[].assignee`) so a flow can e-mail them. Exceptions (formerly "accept risk") can now be unlimited (no expiry) or dated up to ten years; the one-year cap is gone. *History › Exceptions & assignments* adds an *Assignments* tab; assign/unassign actions go to the same audit log.
- **macOS/Linux findings** (category *macOS / Linux*): Full Disk Access missing and system extensions not approved on Macs (from the secure configuration assessment), Defender agent builds 6+ months behind the fleet (`101.YYMM.x`, with an auditd note for Linux < 101.2408), and macOS/Linux fleets without any Intune Defender policy (Jamf-managed Macs are called out). Agent version is now collected from `DeviceTvmSoftwareInventory`.
- **Response readiness** (feature `Response`, default on, category *Response*): automated investigations waiting for approval for 1+ day, Medium/High alerts untriaged for 7+ days, devices isolated for 7+ days without release, failed or stuck response actions, response capabilities never exercised in 90 days on fleets of 25+ Windows devices, and live response sessions that ran or uploaded scripts. Uses the Defender for Endpoint API (`Machine.Read.All`, `Alert.Read.All`). Automation level per device group and live-response tenant settings have no API and are documented as portal checks.
- **Access module rebuilt around Defender XDR unified RBAC**: roles and assignments from `roleManagement/defender` only – who holds which Defender role directly, via group, eligible via PIM for groups or via access package; for which data sources (`/` = all, `Mde`, `Mdi` …); permission groups and a *response/config* tag for roles with response, live response, file collection or settings permissions. **Usage**: last interactive sign-in to the Defender portal per person (Entra sign-in logs, carried forward across runs) and last PIM-for-groups activation. Entra roles that bypass unified RBAC (Global/Security Administrator, Security Operator, Security Reader, Global Reader) are listed separately. New findings (category *Least privilege*): standing permission never used, eligible role never activated, Entra bypass roles, 3+ people with permanent response permissions on all data sources, assignments to individual users. Entra directory roles and Intune RBAC are no longer collected; permissions changed to `RoleManagement.Read.Defender`, `PrivilegedAssignmentSchedule.Read.AzureADGroup`, `AuditLog.Read.All` (added) and `RoleAssignmentSchedule.Read.Directory`, `RoleEligibilitySchedule.Read.Directory`, `DeviceManagementRBAC.Read.All` (removed). Device-group scoping of MDE roles is not exposed by any Microsoft API and is documented as a limitation.
- **Fleet findings** (category *Fleet*): internet-facing devices with high exposure, troubleshooting mode active right now or used 3+ times in 30 days, tampering attempts per device (30 days), devices excluded from Vulnerability Management, untagged devices in tag-driven fleets, and devices inactive for 90+ days that are still in the inventory (machines API, feature `Response`). Device tags, internet exposure, asset value and the new counters are shown on the device page and indexed for large fleets.
- **AgentsInfo aligned with the documented schema**: the Advanced Hunting query now uses `AgentName`, `EntraAgentId`, `EntraBlueprintId` (the previous names would have failed – KQL column names are case-sensitive) and reads `Owners`, `Model`, `Guardrails`, `Endpoints`, `McpServers`, `Permissions`, `SharedWith`, `DeclaredTools`, `DeclaredDataSources`, `ConnectedAgents`, `Channels`. New findings: agent without guardrails (explicitly empty) and agent endpoint flagged as externally connected.
- **Inventory findings** (category *Inventory*): onboarded devices outside every device group (while the tenant uses groups), duplicate device records (same Entra device ID or host name under several Defender IDs), onboarded Windows devices without a management channel (`ManagedBy` unknown – no Defender policy reaches them), and ASR rules kept in audit mode by a policy untouched for 90+ days. `ManagedBy` is now collected from `DeviceInfo`.
- **Update findings** (category *Updates*): Defender platform outside the N-2 support window relative to the newest version in the tenant, platform version sprawl, security intelligence older than three days on devices that are online, and update-ring design – `DisableGradualRelease`, the Critical (time-delay) channel, security intelligence on Broad, no update rings or no pilot ring (Beta/Preview) in fleets of 10+ Windows devices.
- **Dependency findings** (category *Dependency*): settings that are configured but inert because a prerequisite is missing – ASR rules without alerts when the cloud block level is below High, reputation-based ASR rules / EDR in block mode / portal tamper-protection changes without cloud protection, indicators and network protection without behavior monitoring, protections that do not apply in passive mode, exclusions not tamper-protected without `DisableLocalAdminMerge`, network protection on Windows Server without `AllowNetworkProtectionOnWinServer`, and indicator pitfalls (private IPs, URL paths outside Edge, allow + block on the same value, file indicators without `EnableFileHashComputation`).
- **AI agents module (beta)**: cloud agents (Entra Agent ID, Agent 365 package catalog with the legacy registry as fallback, Defender AgentsInfo) with blueprint ID, agent ID and agent user ID, and Conditional Access coverage rated separately for agent identity and agent user.
- **Local AI agents** on endpoints (Defender AgentsInfo): auto-approve, trusted processes, unpinned MCP servers, combined with the device's protection state.
- **ASR rules** on three levels (target · configured · effective), per Defender device group and per device, including policy conflicts and per-rule exclusions.
- **EDR exclusions** view (Linux global exclusions, allow indicators) and **Linux** exclusions, baseline checks and local `mdatp config` weakening.
- **Least privilege per feature** (`-Features Core,Hunting,Indicators,Agents,Access,Inventory`); permissions that are no longer needed are removed.
- **Separation of duties**: app registrations can be created up front by the identity team (`New-GapsioAppRegistrations.ps1`) and attached with `-PortalAppId` / `-DataAppId`; the data-access app is used via workload identity federation (no secret).
- **English/German portal** with a language switch; all scripts and installation output in English.
- **Updates**: daily check for new releases (shown in the portal, no tenant data sent, `GAPSIO_UPDATE_CHECK=false` to disable) and `Update-Gapsio.ps1` with checksum verification, permission and template change detection.

- **Device page**: protection state incl. network protection, controlled folder access and EDR in block mode, ASR per rule, local exclusions, findings, local AI agents, changes and links to Defender and Intune.
- **Defender coverage gaps**: Intune devices not onboarded (feature `Coverage`), inactive or impaired sensors, discovered devices.
- **Unused exclusions**: exclusions without process or file activity in 30 days (Advanced Hunting).
- **Accepted risks**: accept findings and exclusions with justification, owner, ticket and expiry date; audit log.
- **Notifications** about new findings to Teams workflows or Power Automate (`-NotifyWebhookUrl`).
- **Clearer HTTP 403 notices**: when the token was issued and whether the required permission is in it.
- **Charts**: open findings and changes per day (overview), protection per Defender feature as donuts with the devices on hover and click-to-filter (devices), changes per day (change history).
- **Colour-coded change history**: added green, removed red, changed amber with the changed parts marked in *Before*/*After*.
- **Network protection** also from block/audit events when TVM has no assessment for a device.
- **Separate retention**: `-SnapshotRetentionDays` and `-ChangeRetentionDays` (`-RetentionDays` still sets both); re-runs keep the current values.
- **Agent 365 Package Management API** (`/v1.0/copilot/admin/catalog/packages`, `CopilotPackages.Read.All`) as the primary Agent 365 source with publisher, blocked state and availability per agent; the beta registry (`AgentInstance.Read.All`) is only a fallback until its retirement in May 2026 and the portal says which source is in use.
- **Linux baseline**: exact Settings Catalog IDs (`linux_mdatp_managed_*`, verified against a tenant) with the previous patterns as fallback; the Linux tamper protection check rates the device state only, because the Settings Catalog has no such setting.
- **Tenant test data**: ASR per-rule exclusions and single-setting policies are created correctly; Linux test exclusions use the real child settings (no `scopes`, file-name type `_1`); group items with unresolved children are skipped instead of producing an invalid policy.
- **Licence key** per tenant: signed, checked offline, entered in the portal (Settings › Licence) or with `-LicenseKey`; soft enforcement – nothing stops when it expires.
- **Security review page** (threat model, data flows, release verification) and an **SBOM** (CycloneDX) in every release; support policy (`SUPPORT.md`).
- **Public demo** is pseudonymised and leak-checked on every build (names, users, groups, policies, domains, IDs, IPs, profile paths).

### Changed
- Agent 365 registry: HTTP 404 (registry not available in the tenant) is shown as a note instead of a warning.
- The access module (PIM, roles, access packages) is optional and off by default (`-Features …,Access`).
- **Graph API stability**: Agent ID, Conditional Access and role management use Microsoft Graph **v1.0 first** with a remembered fallback to **beta**; beta-only Intune endpoints (Settings Catalog, templates, Remediations) stay on beta. The Agent 365 registry remains beta-only.
