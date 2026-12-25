---
title: Known Microsoft Graph, Defender API & Platform Limitations
description: Transparent documentation of Microsoft Graph beta endpoints, Linux and macOS Settings Catalog caveats, ClickFix clipboard state, Attack Disruption APIs, and third-party MDM limits.
---

# Known limitations

- **Beta APIs**: Intune policies (`configurationPolicies`, `intents`, `deviceConfigurations`), Defender unified RBAC (`roleManagement/defender`) and the agent
  APIs only exist in Microsoft Graph *beta*. Microsoft may change them.
- **Settings Catalog IDs**: the baseline uses the known Defender CSP IDs and patterns for macOS. After the first run the
  baseline page lists every Defender setting found in the tenant – use it to verify and adjust IDs.
- **Linux Settings Catalog IDs** are not documented by Microsoft. The baseline ships the exact IDs verified against a
  tenant (`linux_mdatp_managed_antivirusengine_*`, `linux_mdatp_managed_cloudservice_*`,
  `linux_mdatp_managed_networkprotection_enforcementlevel`) and keeps a pattern (`definitionIdPattern`) as a fallback;
  option values are evaluated by display name (e.g. `real_time`, `admin_only`). The Settings Catalog has **no
  tamperProtection setting for Linux** – that check rates the device state only.
- **Linux exclusions in the Settings Catalog** have no `scopes` child; the scope (AV vs. global) is therefore only known
  for policies that encode it as an option or for the "Global exclusions" template.
- **EDR exclusions**: Linux global exclusions and allow indicators are collected. Automation folder exclusions and alert
  tuning rules are not exposed by Microsoft via API.
- **Sign-in reality** (access module) reads the Advanced Hunting table `EntraIdSignInEvents`, which requires Entra ID
  P2; without P2 the section stays empty with a notice. The table replaced `AADSignInEventsBeta`. `AuthenticationRequirement`
  is the requirement Conditional Access set, not the method that was used.
- **Sign-in reality, stage 2** (device code flow, methods of privileged accounts) reads the Graph sign-in logs, which
  require Entra ID P1. `authenticationProtocol` and `authenticationDetails` exist only in the **beta** endpoint and may
  change. Filtering on `authenticationProtocol` is not listed among the documented `$filter` properties of
  `auditLogs/signIns` – if Microsoft stops accepting it, the device code part shows a notice. Method names are matched
  by text (FIDO2, passkey, Windows Hello, platform credential, certificate); new names may be classified as *Unknown*
  or *not phishing-resistant* until Gapsio is updated. Only active, tenant-wide role assignments count (no
  administrative-unit or app scopes, no PIM-eligible assignments); service principals are skipped. Graph allows
  5 sign-in log requests per 10 seconds, so Gapsio reads at most 5,000 device code sign-ins, 2,000 sign-ins per
  privileged account and at most 200 privileged accounts per run.
- **Office policy baseline (opt-in)** uses the Exchange Online admin API endpoint `adminapi/beta/<tenant>/InvokeCommand`,
  which Exchange Online PowerShell V3 uses but Microsoft does not document for direct use. Microsoft may change it at any
  time; Gapsio then shows the section as unavailable with the reason and never fails the run. Property names and enum
  values follow the cmdlet output; a value in an unexpected format is rated *Unknown*, not *Below*. A rule without
  recipient conditions is treated as covering everyone; coverage gaps by user or group are not resolved. The role
  Global Reader is broader than the cmdlets Gapsio sends.
- **ASR per device group** refers to Defender device groups (MachineGroup). Intune assignments are shown per rule.
- **Agents**: Entra Agent ID and Agent 365 require licences. The Agent 365 inventory comes from the Package Management
  API (`copilot/admin/catalog/packages`, `CopilotPackages.Read.All`, Agent 365 licence); the legacy registry
  (`agentRegistry/agentInstances`, retired from May 2026) is only a fallback. Without either, agents from Entra Agent ID
  and Defender are still shown. Policies with attribute filters (custom security attributes) are rated "unclear" unless
  the optional feature `AgentsDeep` (`CustomSecAttributeAssignment.Read.All`) is enabled.
- **Field names in `DeviceTvmInfoGathering.AdditionalFields`** (`AvScanResults`, `AvPlatformRing` …) and
  `DeviceInfo.ConnectivityType` are not part of the documented schema reference; Gapsio reads them tolerantly and
  skips the related findings when they are absent.
- **GPO-only settings** (e.g. *Turn off Microsoft Defender Antivirus*, `ThreatIdDefaultAction`) are only visible when
  they are delivered through Intune ADMX or show up as registry changes in the last 30 days.
- **Effective settings in the Defender portal** (per device): no public API; Gapsio uses Advanced Hunting instead.
- **Defender capabilities from late 2026 without a policy-state API** – not rated as an on/off toggle because nothing reports their toggle state yet:
  the *Preview features* page in the Defender portal (Gapsio rates the update channels it is scoped to instead),
  whether clipboard monitoring against ClickFix-style paste-and-run lures is locally overridden on a device (Gapsio *does* check the prerequisite Defender platform version `4.18.2608+` for `DefenderSessionHelper.exe`), and vulnerability shielding (network protection
  blocking exploits of known vulnerabilities before a patch is installed). Network protection itself is rated.
  Intune's CIS benchmark auditing (preview) reports compliance in Intune; Gapsio keeps its own MDAV baseline.
- **Intune software compliance policies** (preview) have no documented Graph schema; the related agents check
  matches setting IDs by pattern and skips itself with a notice when the endpoint is not available.
- **Policy conflicts** are derived from the Intune policies and their assignments, not from the conflict state Intune
  reports per device. Devices without an Entra device ID are only matched by "all devices/users" assignments.
  Opposite include/exclude Intune assignment filters on the same filter ID are excluded as non-conflicting; other
  conflicts involving assignment filters are flagged so they can be verified against the filter rules.
- **Attack disruption**: the device discovery mode, the remediation level of device groups and the exclusions from
  automated response have no API. Gapsio lists them as "not measurable" and names the portal page.
- **Exploitable vulnerabilities** need the Defender Vulnerability Management tables (Defender for Endpoint P2 or
  Defender Vulnerability Management); without them the view is not available. "Exploit available" is Microsoft's
  `IsExploitAvailable` – no external catalogue such as CISA KEV is downloaded (no outbound calls). Only the
  `GAPSIO_CVE_LIMIT` CVEs with the highest risk are listed, 50 devices per CVE and 20 CVEs per device are kept;
  critical/exposed assets from the Exposure Management graph are not used, only `DeviceInfo` asset value.
- **Custom detection rules**: Microsoft no longer returns the run history through the API; alert counts per rule are
  matched by alert title and are missing for rules with a dynamic title.
- **Device control**: only Intune policies are visible (not Group Policy); USB mounts come from Defender's media
  usage events, policy events are capped by Microsoft at 300 per device and day.
- **macOS with third-party MDM** (e.g. Jamf): profiles deployed there are not visible via Graph; local `mdatp` changes are.
- **Origin of local exclusions** (Windows): entries under `…\Policies\…` count as GPO, all others under
  `…\Windows Defender\Exclusions` as local. Exclusions set from script files only show the script call.
- **Exclusions without activity** are checked tenant-wide (any device) over the 30 days Advanced Hunting keeps. Values
  with wildcards or environment variables are not checked. Results above 100,000 rows are collected in shards; if a
  shard is still truncated the exclusions stay "not checked" and the run shows a notice.
- **Very large fleets**: a run is limited by the Advanced Hunting budget (45 calls/minute, 10 minutes of query
  time per hour) and the Function timeout of 60 minutes. Up to about 300,000 devices fit into one run; beyond that
  the collection should be scheduled less often or the per-device queries reduced via `-Features`.
- **Device page**: Gapsio does not resolve which groups a device is a member of, so it shows policy assignments
  instead of the exact set of policies that apply to the device.
- **Assignments**: policies without assignments count as "not effective" and do not count for the baseline. The
  baseline is evaluated tenant-wide, not per device group.
- **Device state** from `DeviceTvm…` (tamper protection, running mode) is refreshed by Defender only every few hours.
- **Tenant baseline**: the CIS recommendation numbers follow the CIS Microsoft 365 Foundations Benchmark v5.0.0 and can
  change with a new benchmark version; Gapsio covers a selection of Entra ID controls, not the whole benchmark (no
  Exchange, SharePoint, Teams or Purview recommendations, no check that privileged accounts are cloud-only, no email
  one-time passcode check). Number matching in Microsoft Authenticator is enforced by Microsoft and has no setting to
  read. PIM-eligible Global Administrators need Entra ID P2; without it only active assignments are counted. Group
  members of role-assignable groups are not expanded. Secure Score points marked *resolved through third party*
  cannot be verified by Gapsio either – they are listed for review. The comparison averages are returned by Microsoft
  as they are.
- **New Graph permissions** of a managed identity take effect only with its next token. Azure caches managed identity
  tokens for up to 24 hours, so a feature added later can show HTTP 403 notices until then.
