---
title: Microsoft Defender Exclusions, Effective ASR Rules & Baseline Audit
description: Audit effective Microsoft Defender for Endpoint exclusions (Intune, local, indicators, EDR-blinding), unused exclusions, ASR rules per device, MDAV baseline drift, policy conflicts, USB Device Control, and Attack Disruption readiness.
---

# Endpoint

Always on (feature `Core`); `Hunting`, `Indicators` and `Inventory` add data sources.

## Exclusions

- From every source, for **Windows, macOS and Linux**: Intune / Security Settings Management (Settings Catalog, endpoint
  security templates, legacy device configuration) and allow indicators from Defender for Endpoint.
- **Local exclusions on devices** (feature `Hunting`): Windows via registry events, macOS/Linux via `mdatp exclusion …` and
  `mdatp threat allowed …` commands. Gapsio keeps the history beyond the 30 days of Advanced Hunting and attributes the
  calling process and command line (e.g. `powershell.exe … Add-MpPreference`).
- **Exclusions that also blind EDR** (own view): Linux global exclusions (policy or `mdatp … --scope global`) and allow
  indicators. Windows and macOS exclusions only affect antivirus.
- **Risk rating** for every exclusion: whole folders or drives, wildcards, file type exclusions, interpreters as process
  exclusions, user-writable paths. Contextual exclusions and SHA256 indicators count as good practice.

## Unused exclusions

Gapsio checks in Advanced Hunting whether excluded processes, paths and file types showed **any process or file
activity on any device in the last 30 days**. Exclusions without activity are flagged as "No activity (30 days)" – likely
leftovers that nobody dares to delete. Values with wildcards or environment variables are not checked. (Exclusions only
affect antivirus scanning; Defender's EDR sensor still records the activity, which is what makes this check possible.)

## ASR rules

Three levels – target · configured · effective – overall, **per Defender device group** and **per device**:

- Conflicts between policies (e.g. Warn in one policy, Block in another)
- Global ASR exclusions and per-rule exclusions
- Effective mode from `DeviceTvmInfoGathering` (AsrConfigurationStates), with TVM as fallback
- Rules permanently in audit, rules below the minimum, rules not configured at all

## Devices

Every device has its own page (click the device name): protection state (running mode, real-time, behaviour, cloud and
PUA protection, tamper protection, **network protection**, controlled folder access, EDR in block mode, signatures, sensor
health), ASR rules on the device against the target, local exclusions with who/when/command line, findings, local AI
agents, policies with exclusions and their assignments, the change history and direct links to the device in the
Defender portal and in Intune.

### Network protection

Gapsio reads network protection per device from Defender's secure configuration assessment (TVM). Devices without an
assessment fall back to network protection events of the last 30 days: block events mean it is on, audit events only
mean audit mode (shown as off). Devices with neither stay "unknown" – the device page says which source was used.

## Defender coverage gaps

The **Coverage gaps** tab lists devices Defender does not (fully) protect:

- Intune-managed Windows, macOS and Linux devices (synced in the last 30 days) that never showed up in Defender – feature `Coverage`
- onboarded devices whose sensor is inactive, misconfigured or has impaired communications
- devices that have **not reported** in the lookback (`GAPSIO_DEVICE_LOOKBACK_DAYS`, default 7 days), listed as
  *sensor inactive*. Defender keeps the last configuration assessment of such a device, so Gapsio still lists it.
  The device list and the device page label it **not reporting**, and its findings carry the label **last known
  state** – they describe what the device reported last, not what is true today. Severity does not change. When the
  device information query itself fails, no device is labelled.
- devices found by Defender device discovery that can be onboarded

## MDAV baseline

Windows, macOS and Linux checks on three levels: target · configured in Intune · effective on the device (tamper
protection, running mode, real-time, cloud, behaviour and PUA protection, sensor communication). Linux: local weakening
via `mdatp config …` and changes to `mdatp_managed.json` outside of Defender. See [customising the baseline](../baseline.md).

Since 0.9.0 the Windows baseline also checks **runtime protection for local AI agents** (`AiAgentProtection` = block),
and every Windows device carries the mode its assigned policies set – see
[Agents › Runtime protection for local agents](agents.md#runtime-protection-for-local-agents).

### ASR telemetry

`DeviceEvents` action types `Asr…Audited` / `Asr…Blocked` (30 days) are counted per rule with the top five
triggering processes. A rule that is still in audit mode and produced **no audit event** is reported as
*ASR rule ready for block mode*; otherwise the finding lists the processes to review before switching.

## Combined findings

Findings that only appear when several signals meet, for example:

- tamper protection off **and** local exclusions present
- passive mode **and** local exclusions
- local exclusions effective because `DisableLocalAdminMerge` / `exclusionsMergePolicy` is missing
- a local AI agent with auto-approve on a weakened device (see [AI agents](agents.md))

## Dependency findings

Many Defender features silently depend on another one. The *Dependency* category flags settings that are
configured but cannot work:

| Configured | Needs | Otherwise |
|---|---|---|
| ASR rules in block/warn | `CloudBlockLevel` ≥ High (High Plus for EDR alerts) | blocks happen, but no alerts |
| Reputation-based ASR rules (prevalence, ransomware), EDR in block mode, portal tamper-protection toggle, BAFS | cloud-delivered protection | inert on devices with cloud protection off |
| Custom indicators, network protection, web content filtering | behavior monitoring | silently stop working |
| ASR, network protection, cloud protection, indicators | Defender Antivirus in active mode | not enforced in passive mode |
| Tamper protection for exclusions | `DisableLocalAdminMerge` = 1 via Intune / security settings management | local admins can still add exclusions |
| Network protection on Windows Server | `AllowNetworkProtectionOnWinServer` (+ `AllowDatagramProcessingOnWinServer`) | stays off on servers |
| File hash indicators | `EnableFileHashComputation` | new files are matched late |

Indicator pitfalls are reported too: private (RFC 1918) IP indicators are ignored, URL indicators with a path
only match in Microsoft Edge, and an allow and a block indicator for the same value resolve by creation order.

## Update findings

The *Updates* category looks at how Defender itself is kept current:

- **Platform age (N-2)** – the platform version (`4.18.YYMM*.x`) of every active Windows device is compared with the
  newest version in the tenant. More than two monthly releases behind is Medium, six or more is High. Microsoft only
  supports the current and the two previous platform releases.
- **Version sprawl** – four or more different monthly platform releases across 10+ devices usually means a broken
  update path for a subset of the fleet.
- **Signature age** – a device that was seen in the last 14 days but whose security intelligence was published
  three or more days ago (High from seven days). This catches devices where the "up to date" flag is misleading.
- **Update rings** – `DisableGradualRelease`, the Critical (time-delay) platform/engine channel and security
  intelligence on the Broad channel are flagged. In fleets of 10+ Windows devices Gapsio also reports when no
  platform/engine channel is configured at all or when no policy puts a pilot group on Beta/Preview.
- **Effective update channel** – the channel each device actually reports (`AvPlatformRing` / `AvEngineRing` from
  `DeviceTvmInfoGathering`). Servers, Windows Server and devices with asset value *High* on Beta or Preview are
  Medium; more than 25 % of 10+ devices with a reported channel on Beta/Preview is Low (the pilot is too large for
  safe deployment). The channels matter twice since late 2026: the Defender portal's *Preview features* page can
  scope single preview features to a channel, so devices in early channels also get preview features first.
- **ClickFix clipboard protection readiness** – Defender's built-in clipboard monitoring against ClickFix social-engineering attacks (`DefenderSessionHelper.exe`) requires Antivirus platform `4.18.2608` or later. Active Windows clients running older platforms are aggregated into one finding (Medium from 25 % of Windows clients, otherwise Low).

## Inventory findings

The *Inventory* category covers grouping and record hygiene – things that quietly undermine RBAC, automation
and policy reach:

- **Ungrouped devices** – the tenant uses device groups, but some onboarded devices fall into *Ungrouped devices
  (default)*. They inherit the default group's automation level and visibility.
- **Duplicate device records** – the same Entra device ID or host name appears under several Defender device IDs
  (golden image onboarded before sysprep, reimaging without offboarding). Counts, grouping and per-device
  indicators are distorted and the stale record keeps showing an old protection state.
- **No management channel** – onboarded Windows devices whose `ManagedBy` is unknown: neither Intune, ConfigMgr
  nor security settings management reach them, so none of the Defender policies Gapsio evaluates apply.
- **Windows Servers outside Intune / Defender Security Settings Management** (Medium) – onboarded Windows Servers managed only via legacy/external channels (`ConfigMgr` etc.) instead of Intune Server Management (preview) or Defender Security Settings Management; Intune security baselines and central exclusions cannot be enforced there.
- **Multi Admin Approval missing** (Medium, *Hygiene*) – checks Intune `operationApprovalPolicies` (`DeviceManagementRBAC.Read.All`) and flags when no policy requires a second administrator to approve role, script or endpoint security configuration changes (skipped cleanly if the permission is not yet granted on existing tenants).
- **Eternal audit** – an ASR rule is assigned in audit mode by a policy that has not been modified for 90+ days.
  Audit is an evaluation step, not a protection state.
- **Linux antivirus or tamper protection in audit mode** – assigned Linux policies keep antivirus or tamper
  protection (both generally available since late 2026) in *audit* mode. Gapsio reports this as rollout hygiene: useful for short
  pilots, but not a target state.

## Fleet findings

The *Fleet* category covers exposure and operational hygiene across the device estate. Sources are the
documented `DeviceInfo` columns (`IsInternetFacing`, `ExposureLevel`, `AssetValue`, `IsExcluded`,
`ExclusionReason`, `DeviceManualTags`, `DeviceDynamicTags`, `RegistryDeviceTag`, `IsTransient`), the
`DeviceEvents` action types `AntivirusTroubleshootModeEvent` and `TamperingAttempt` (30 days) and – with the
`Response` feature – the Defender for Endpoint machines API.

- **Internet-facing device with high exposure** (Medium; High when tamper protection is off or Defender runs in
  passive mode) – reachable from the internet and rated *High* exposure at the same time.
- **Troubleshooting mode active** (High, per device) – a troubleshooting-mode session started within the last
  four hours. While it is active, local administrators can change policy-managed settings and switch off tamper
  protection; policy changes are not applied.
- **Troubleshooting mode used repeatedly** (Medium, per device) – three or more sessions in 30 days; fix the root
  cause in policy instead of weakening the device over and over.
- **Tampering attempts** (Medium; High for 10+ attempts or when tamper protection is off on that device) – the
  number of `TamperingAttempt` events per device in 30 days. Typical for persistence and defence evasion, but also
  for scripts that write Defender settings directly.
- **Excluded from Vulnerability Management** (Low) – devices with `IsExcluded`; they vanish from exposure score,
  recommendations and vulnerability reports.
- **Devices without a device tag** (Low) – only when at least half of the fleet (10+ devices) carries a tag, so
  tag-scoped device groups, indicators or automation rules have gaps.
- **Inactive 90+ days, still in the inventory** (Low) – devices whose sensor has been *Inactive* for at least
  90 days, from the machines API. Offboarding candidates; they keep counting against groups, reports and licences.

- **Operating system out of support** (Medium; High for Windows 7/8 and Server 2008; Low while the end date is still
  ahead) – one finding per OS: Windows 10 (except LTSC 2019/2021 builds), Windows 11 21H2/22H2/23H2, Windows Server
  2008 R2/2012/2012 R2/2016, and macOS older than the three releases Defender supports (n-2, counted by release so
  15 → 26 is one step). ESU is mentioned where Microsoft offers it.
- **No quick scan in 14 days / never a full scan** (Low) – from `AvScanResults` in `DeviceTvmInfoGathering`, Windows
  devices in active or EDR-block mode only.
- **Standard connectivity** (Low) – devices whose `DeviceInfo.ConnectivityType` is still *Standard* while others use
  streamlined connectivity.
- **WSL without the Defender plug-in** (Medium) – Windows Subsystem for Linux in the software inventory without the
  Defender for Endpoint plug-in for WSL.
- **PsExec/WMI ASR rule blocks on ConfigMgr clients** (Medium, ASR) – Microsoft documents the rule as incompatible with
  Configuration Manager.
- **Detected threats are allowed to run** (High, per device) – `ThreatIdDefaultAction` / `ThreatSeverityDefaultAction`
  registry values set to *Allow* (6) or *NoAction* (9) in the last 30 days (`DeviceRegistryEvents`).
- **High-risk browser extension** (Medium; High for *Critical*) – one finding per extension that Vulnerability
  Management rates *High* or *Critical* (`DeviceTvmBrowserExtensions`, active installations only), with the browsers,
  device count and a device sample. The table exists only with Defender Vulnerability Management (standalone, or the
  add-on to Defender for Endpoint Plan 2); without it the check is skipped with a notice. Extensions run with the user's sessions and cookies outside the reach of ASR,
  SmartScreen and AV scanning; block them with `ExtensionInstallBlocklist` or move to an allowlist.
- The **passive-mode** finding now says whether a third-party AV is visible at all (no product → likely a leftover
  `ForceDefenderPassiveMode` or a fake security-center registration) and whether EDR in block mode backs it up.
- **Unhealthy on several fronts** (Medium; High when real-time protection is off on any of them or the count reaches
  5 devices / 5 % of the fleet) – devices seen in the last 14 days that fail at least two endpoint health signals at
  once: sensor not *Active*, antivirus or real-time protection off, outdated signatures / engine / platform. One
  aggregated finding with a device sample; each signal alone is handled by its own check. It mirrors the Defender
  portal's device health view and gives you a short, prioritised list to start with.

### Intune integration (feature `Coverage`)

- **Intune connection to Defender for Endpoint not enabled** (High) – the Defender connector is missing or not
  *enabled*; device risk never reaches compliance.
- **Defender connector off for platforms in use** (Medium) – Windows/macOS/iOS/Android toggle off while onboarded
  devices of that platform exist; **no heartbeat for 2+ days** (Medium).
- **Device risk not part of compliance** (Medium) – no assigned compliance policy with *Require the device to be at or
  under the machine risk score* for a platform in use; **policies tolerating medium/high risk** (Low).
- **No Conditional Access policy requires a compliant device** (Medium).

Per-device Fleet findings are rolled up in large fleets like every other per-device finding (see
[Operations › Large fleets](../operations.md#large-fleets)). The device page shows tags, internet exposure,
asset value, tampering and troubleshooting counters.

## macOS and Linux

The Linux baseline also has **Memory scan enabled** (Low): Defender for Endpoint on Linux can scan process
memory for threats that never touch the disk. It is generally available since December 2026 (it started as a preview
in the Insiders-slow channel), still off by default, and Microsoft recommends the default unless its support advises
otherwise – so the check is a prompt to decide, not a
must: accept it for servers where the performance impact is not acceptable. The setting ID is matched by pattern and
has not been confirmed against a tenant.

The *macOS / Linux* category covers what is different on non-Windows endpoints – the places where Defender is
installed but not actually working:

- **Full Disk Access missing** (High, per Mac) – without the TCC grant the sensor cannot read protected folders.
  Deploy the PPPC profile through MDM; users cannot grant it reliably.
- **System extensions not approved** (High, per Mac) – endpoint security or network extension not loaded: no
  real-time protection, no EDR data, no network protection.
- **Agent build 6+ months behind** (Medium, per platform) – Defender for macOS/Linux versions encode their month
  (`101.YYMM.x`); devices six or more months behind the newest build in the fleet are listed. Linux builds before
  101.2408 still rely on auditd, which is no longer supported as event provider.
- **Platform without an Intune Defender policy** (Medium; Low when all Macs are managed by another MDM such as
  Jamf) – Gapsio can only observe the device state then, not the intended configuration.

## Response readiness

Feature `Response` (default on; Defender for Endpoint API `Machine.Read.All`, `Alert.Read.All`). Protection
settings are one half of Defender; whether anyone can and does respond is the other. Gapsio reads the response
actions of the last 90 days and the alerts of the last 30 days with their automated-investigation state:

- **Investigations waiting for approval** (High) – automated investigation found remediation actions, the device
  group is on semi-automation and nobody approved for more than a day. The threat stays until someone clicks.
- **Untriaged alerts** (Medium) – Medium/High alerts still *New* after seven days.
- **Forgotten isolations** (Medium) – a device isolated for more than seven days without release.
- **Failed or stuck actions** (Low) – three or more actions failed, timed out or pending for 2+ days.
- **Response never exercised** (Low) – 25+ Windows devices and no isolation, live response, investigation
  package or code restriction in 90 days: nobody has verified that response works (permissions, live response
  enabled, servers included).
- **Live response with scripts** (Low) – who ran or uploaded scripts through live response; a prompt to check
  the library and the *unsigned script execution* setting.

Not available through any API and therefore not shown: the automation level per device group and the
live-response tenant settings (enabled, for servers, unsigned scripts). Both have to be checked in the portal
under *Settings → Endpoints*.

## Policy conflicts

No extra permission. Two or more assigned Intune policies can configure the same setting with different values for
the same device. Microsoft documents the result: all policy types have equal priority, and *"when multiple policies
configure the same setting with different values, the setting might fail to apply and be flagged as conflicted"*
([Manage endpoint security policies](https://learn.microsoft.com/intune/intune-service/protect/endpoint-security-policy)).
For ASR rules, *"settings that are in conflict aren't added to the superset of rules"*
([ASR policy](https://learn.microsoft.com/intune/intune-service/protect/endpoint-security-asr-policy)) – the rule may
not be active at all. The Defender portal shows this per device (*Effective settings*, Windows only); Gapsio shows it
for the fleet:

- which setting, which values, which policies
- how many devices receive more than one value (resolved through the assignments: all devices/users, groups the
  device or its last user is in, minus exclusion groups)
- one finding (Medium, category *Policy conflict*) listing the settings

Compared are single-value settings (choices, switches, numbers) of Settings Catalog and endpoint security policies.
Lists such as exclusions merge and are not conflicts. Policies that go to different devices (rings) are not
conflicts. Without device data (feature `Hunting` off) the overlap is judged by the assignment texts.

## Device control

No extra permission (needs `Hunting` for the usage data). Gapsio sets the USB storage that is actually used against
the device control policies that reach those devices:

- **USB drive mounts** per device in the last 30 days (Advanced Hunting `DeviceEvents`, action type
  `UsbDriveMounted`) – Defender reports media usage for onboarded devices by default
- **Intune policies** with device control, removable storage or device installation settings, and the devices they
  reach through their assignments
- **Policy events** (`RemovableStoragePolicyTriggered`): how often a policy fired and how often it denied access

Finding (Medium, category *Device control*): USB storage used on devices that no device control policy reaches.

Limits stated by Microsoft: device control is supported on Windows 10/11 and macOS, not on servers (USB use on
servers is listed but not a finding); policy events are only written for policies with an audit entry and capped at
300 per device and day ([device control report](https://learn.microsoft.com/defender-endpoint/device-control-report)).
Device control configured by Group Policy is not visible to Gapsio.

## Attack disruption readiness

No extra permission. [Automatic attack disruption](https://learn.microsoft.com/defender-xdr/configure-attack-disruption)
contains compromised users and devices – if its prerequisites are met. Gapsio checks what can be verified and lists
the rest as **not measurable** with the place to check it; nothing is assumed.

| Prerequisite | Source | Result |
|---|---|---|
| Sense agent 10.8470 or later (Contain User) | `DeviceInfo.ClientVersion` | Gap with the devices below the minimum |
| Devices that disruption can act on | Coverage gaps of this run | Gap when devices are not onboarded or their sensor is not working |
| Defender for Identity signals (disabling Active Directory accounts) | `IdentityDirectoryEvents`, 7 days | OK, or *review* (cloud-only tenants do not need it) |
| Device discovery in Standard mode (Contain Device) | no API | not measurable – *Settings › Device discovery* |
| Remediation level of the device groups | no API | not measurable – *Settings › Endpoints › Device groups* |
| Exclusions from automated response (users, device groups, IPs) | no API | not measurable – *Settings › Microsoft Defender XDR › Automated response* |

The page also lists what disruption did in the last 30 days (`DisruptionAndResponseEvents`: blocked sign-ins, SMB
and RPC access of contained users). Finding (Medium, category *Response*): Contain User cannot be enforced on devices
with an older Sense agent.

## Exploitable vulnerabilities

No extra permission (feature `Hunting`, `ThreatHunting.Read.All`); needs the Defender Vulnerability Management tables
(Defender for Endpoint P2 or Defender Vulnerability Management). Defender already lists every CVE – Gapsio adds what it
cannot: **which exploitable CVE sits on a device whose protection Gapsio found weakened** or that is reachable from the
internet. Portal: *Endpoint › Exploitable vulnerabilities*; the device page lists the device's CVEs (top 20).

Two Advanced Hunting queries
([`DeviceTvmSoftwareVulnerabilities`](https://learn.microsoft.com/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilities-table),
[`DeviceTvmSoftwareVulnerabilitiesKB`](https://learn.microsoft.com/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilitieskb-table)):

1. Per CVE with an exploit (`IsExploitAvailable`) or CVSS ≥ 7 or severity Critical/High: devices, CVSS, severity,
   published date, recommended security update, software (vendor, name, version), CVE tags. The
   `GAPSIO_CVE_LIMIT` (default 200, max 1000) CVEs with the highest risk are listed – exploit first, then CVSS, then
   device count; more are marked *truncated*.
2. The devices of the listed CVEs, matched with the device records of the same run.

A device counts as **weakened** when Gapsio found: Tamper Protection off, antivirus or real-time protection off,
passive mode, EDR in block mode off, cloud protection off, ASR rules below the target mode, or high-risk local
exclusions. Internet exposure (`IsInternetFacing`) and asset value come from `DeviceInfo`.

**Priority (0–100)** per CVE: exploit available +40; CVSS ≥ 9 +20 (≥ 7 +10); at least one internet-facing device +15;
at least one weakened device +15; at least one device with asset value *High* +10.

| Severity | Finding (category *Vulnerability*) |
|---|---|
| High | Exploit available **and** at least one affected device is weakened or internet-facing |
| Medium | Exploit available, CVSS ≥ 7 or severity Critical/High, published at least `GAPSIO_CVE_AGE_DAYS` (default 30) days ago, no weakened or internet-facing device |
| – | No exploit: listed, no finding (Defender Vulnerability Management covers it) |

Each finding names the devices (first 10), the weakened protection per device, the software and the recommended
update; its key is based on the CVE ID, so accepting it survives count changes. At most `GAPSIO_CVE_FINDINGS`
(default 25) CVEs get their own finding – the rest is one aggregated finding per severity. Without the tables the
view says *not available* and the run carries a notice; nothing fails.

## Custom detection rules

Feature `Detections` (off by default; Graph `CustomDetection.Read.All`). Custom detection rules are your own
detections, and nobody is notified when one stops. Gapsio reads the rules
([`security/rules/detectionRules`](https://learn.microsoft.com/graph/api/security-rulesroot-list-detectionrules))
and shows per rule: status, schedule, alert severity, automated actions, device-group scope, who changed it and when.

| Severity | Finding |
|---|---|
| High | Rules that Defender switched off automatically (status `autoDisabled`) |
| Medium | Rules whose last run failed – only when the API still returns the run details |
| Low | Disabled rules, with who changed them last |
| Low | Rules that act automatically (isolate devices, disable users, quarantine files, move or delete mail) |

Rule changes appear in the change history (who changed which rule). Alerts of the last 30 days are matched by the
rule's alert title (`AlertInfo`); rules with a dynamic title show no number.

!!! note "Run history"
    Microsoft removed the run history from the API (`lastRunDetails` is deprecated). Gapsio uses it when a response
    still carries it; its absence is never read as "the rule ran fine". The reliable signal is the rule status.
