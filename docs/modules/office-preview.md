---
title: Microsoft Defender for Office 365 Posture – Exchange, Teams, SharePoint & Anti-Phish Drift
description: "Audit Defender for Office 365 across Exchange Online, Teams, SharePoint, and OneDrive using ThreatHunting.Read.All: inbox phish/malware, allow bypasses, Safe Links click-throughs, malicious SPO files, click-to-alert chains, and 400-day policy drift."
---

# Office (all workloads) – Defender for Office 365

> Optional module (GA, `-Features ...,Office` or `-Features ...,OfficePreview`): telemetry and cross-workload correlation across Exchange Online, Microsoft Teams, SharePoint Online, OneDrive for Business and Defender XDR alerts.

The Office module answers one question for Defender for Office 365: **what got through across every workload, why did it get through, and where did it lead?** It reads mail, URL click, attachment, Teams, SharePoint/OneDrive and alert telemetry plus the audit trail in Advanced Hunting – it is not a copy of the Defender portal and it does not read policy settings.

## What it checks

Every check uses documented columns of the Defender XDR hunting schema
([EmailEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-emailevents-table),
[EmailPostDeliveryEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-emailpostdeliveryevents-table),
[EmailAttachmentInfo](https://learn.microsoft.com/defender-xdr/advanced-hunting-emailattachmentinfo-table),
[EmailUrlInfo](https://learn.microsoft.com/defender-xdr/advanced-hunting-emailurlinfo-table),
[UrlClickEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-urlclickevents-table),
[CloudAppEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-cloudappevents-table),
[AlertInfo](https://learn.microsoft.com/defender-xdr/advanced-hunting-alertinfo-table) / [AlertEvidence](https://learn.microsoft.com/defender-xdr/advanced-hunting-alertevidence-table)),
last 30 days.

| Check | Workload | How it is measured | Finding |
|---|---|---|---|
| **Phish and malware still in inboxes** | Email | `ThreatTypes` is phishing or malware (the current verdict) and `LatestDeliveryLocation` is the inbox | High |
| **Threats delivered by an allow** | Email | Threat verdict and `OrgLevelAction` or `UserLevelAction` is an allow – with the policy that allowed it | High when delivered, otherwise Medium |
| **Safe Links click-through** | Email / Teams / Office | `IsClickedThrough`: the user saw the warning and continued | Medium |
| **Safe Links workload gaps** | Teams / Office apps | Email records Safe Links clicks, while `Teams` (with active Teams messages) or `Office` shows 0 clicks in `UrlClickEvents` | Medium (Teams) / Low (Office apps) |
| **Own sender domains failing DMARC** | Email | Inbound mail whose From domain is one of the domains in your outbound mail, DMARC failed, still delivered | High |
| **High-risk attachments delivered** | Email | Delivered inbound `EmailAttachmentInfo` with executable/lure extensions (`.html`, `.svg`, `.iso`, `.lnk`, `.one`, scripts, binaries) or macro Office files | High (with threat verdict) / Medium |
| **Outbound threat mail** | Email | `EmailDirection == "Outbound"` rated as phishing, malware or delivered spam (compromised-account signal) | High (phish/malware) / Medium (delivered spam) |
| **Malware in SharePoint, OneDrive & Teams files** | SharePoint / OneDrive / Teams | `FileMalwareDetected` in `CloudAppEvents`, joined by `ObjectId` with `FileDownloaded`, `FileSyncDownloadedFull` and external/secure sharing events | High (downloaded or shared) / Medium |
| **Click-to-alert chains (24 h)** | Cross-workload (MDO → MDE/Identity) | `UrlClickEvents` (click-through or allowed threat click) joined by `AccountUpn` with High/Medium `AlertInfo`/`AlertEvidence` within 24 hours | High |
| **Cross-workload threat domains** | Cross-workload (Email + Teams) | Phishing or malware `UrlDomain` values appearing in both `EmailUrlInfo` and `MessageUrlInfo` | High |
| Post-delivery actions | Email | Phish ZAP, malware ZAP, manual remediation (`EmailPostDeliveryEvents.ActionType`) | – (context) |
| Trends | Dashboard | Threat types and delivery outcomes per day, threats by type and classification | – (context) |

A check that cannot be read is shown as **failed** – its number is missing, not zero, and it raises no finding.
Optional tables that not every tenant has (`MessageEvents`, `CloudAppEvents`, `EmailAttachmentInfo`, `EmailUrlInfo`, `AlertInfo`/`AlertEvidence`) are shown as **not available** (grey) instead of failed when missing.

!!! note "Organisation-level and mailbox policies"
    `OrgLevelPolicy` is a policy defined by the organisation (Tenant Allow/Block List, transport rules, connectors).
    `UserLevelPolicy` is the **recipient's own mailbox policy**, such as the safe senders list – not an admin policy.
    Gapsio keeps the two apart: an allow on mailbox level means a user's safe sender entry delivered mail the
    organisation would have stopped.

## Policy map

Three tables for inbound mail:

- **Which protection acted** – the policy type that determined the final action (`EmailActionPolicy`: anti-spam,
  anti-phishing spoof, Safe Attachments, transport rules …) and the action taken
- **Organisation-level policies** – what each policy did, how many of its messages carried a threat verdict
- **Mailbox policies of the recipients** – the same for safe and blocked sender lists

## Policy changes

Every change to a protection policy of Defender for Office 365 and Exchange Online Protection, with who made it,
when, and the values that were set: anti-spam (inbound, outbound, connection filter), anti-malware, Safe Links, Safe
Attachments, the tenant-wide Defender for Office 365 settings, preset security policies, the Tenant Allow/Block List,
transport rules, quarantine policies, DKIM, the Teams protection policy and advanced delivery.

A change is rated **weakens protection** when the value it sets lowers protection in itself, for example:

| Policy type | Values rated as weakening |
|---|---|
| Anti-spam | High confidence phishing not quarantined, phishing moved to the mailbox, spam left in the inbox, ZAP off, allowed senders or domains |
| Anti-malware | Common attachments filter off, ZAP off |
| Safe Links | A protection switched off (mail, Teams, Office, URL scanning, internal senders), click-through allowed, URLs excluded from rewriting |
| Safe Attachments | Switched off, or action *Allow* / *Monitor* |
| Tenant Allow/Block List | An allow entry – called out separately when it never expires |
| Transport rule | `SetSCL -1`, or a header that skips Safe Links or Safe Attachments processing |
| Other | A rule disabled, a preset security policy switched off, DKIM signing off, ZAP for Teams off, an IP allow list in the connection filter, an advanced delivery override |

Finding: *Policy changes weakened Defender for Office 365 protection* (High). Failed cmdlet calls are listed but not
rated. Anti-phish policies are listed here and rated in the anti-phish drift view, which compares with the value
before. Source: the Exchange admin audit trail in `CloudAppEvents`. Advanced Hunting keeps 30 days; Gapsio keeps the
changes for 400 days (`state/office-policy-history.json`).

## Quarantine

Releases, release requests and their denials, deletions and previews of quarantined mail (audit operations starting
with `Quarantine`), and who released. Each release is matched with the mail in `EmailEvents` through the network
message ID. Finding: *Messages with a phishing or malware verdict were released from quarantine* (Medium; High when
malware is among them). The page says how many releases could be matched – verdicts are only known for those. A
release can be the correct handling of a false positive; the finding asks for a review, it does not claim a mistake.

## Teams protection

Teams messages that Defender for Office 365 rates as phishing or malware
([MessageEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-messageevents-table),
[MessagePostDeliveryEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-messagepostdeliveryevents-table),
[MessageUrlInfo](https://learn.microsoft.com/defender-xdr/advanced-hunting-messageurlinfo-table)): blocked, delivered,
removed afterwards by ZAP or manual remediation, the senders and the domains of the URLs in these messages. Finding:
*Teams messages rated phishing or malware were delivered and not removed* (High) – delivered messages for which no
post-delivery action is recorded.

## SharePoint, OneDrive & cross-workload

The portal page **SharePoint & cross-workload** (`#/officeworkloads`) brings together everything beyond pure inbound email filtering:

- **Malicious collaboration files:** SharePoint Online, OneDrive for Business and Teams files flagged with `FileMalwareDetected`, correlated with subsequent downloads (`FileDownloaded`, `FileSyncDownloadedFull`) and sharing events (`AnonymousLinkCreated`, `SecureLinkCreated`, `SharingSet`).
- **Click-to-alert chains:** Users who clicked past or were allowed through a threat link in Exchange, Teams or Office apps and then triggered a High or Medium Defender alert within 24 hours.
- **Email + Teams campaign overlap:** Threat URL domains observed in both inbound email and Microsoft Teams conversations.
- **Outbound compromise signals:** Internal accounts sending phishing, malware or delivered spam outbound.
- **Delivered high-risk attachments:** Inbound delivered `.html`, `.htm`, `.svg`, `.iso`, `.lnk`, `.one`, script, executable and macro-enabled Office attachments.

## Anti-phish drift

Who changed which anti-phish policy setting (phishing threshold, impersonation and spoof actions, exclusions), rated
as *weaker* or *stronger*, and how the share of delivered phishing moved in the seven days before and after. The
changes come from the Exchange admin audit trail in `CloudAppEvents`; this needs the Microsoft 365 connector of
Defender for Cloud Apps. Findings: *Anti-phish protection was weakened* (High), *More phish delivered after a policy
change* (Medium).

## Policy baseline

*Opt-in, feature `OfficePolicies` (`GAPSIO_FEATURES` contains `exo`).* Reads the actual EOP and Defender for Office 365
configuration and compares it with Microsoft's **Standard** and **Strict** recommendations
([Recommended settings for EOP and Microsoft Defender for Office 365 security](https://learn.microsoft.com/defender-office-365/recommended-settings-for-eop-and-office365)).
The values are in [`config/mdo-baseline.json`](https://github.com/dominikhoefling/gapsio/blob/main/src/functionapp/config/mdo-baseline.json)
(about 60 settings with Standard value, Strict value, severity, reason and fix in English and German); put your own copy
into the storage container `config` as `mdo-baseline.json` to change it.

**How it reads.** The Exchange Online admin API – the REST API behind Exchange Online PowerShell V3
(`POST https://outlook.office365.com/adminapi/beta/<tenant>/InvokeCommand`) – with an app-only token, the permission
`Exchange.ManageAsApp` and the read-only role Global Reader ([why that is read-only](../permissions.md#office-policy-baseline-why-exchangemanageasapp-is-read-only-here)).
Only these `Get-` cmdlets can ever be sent (hard allow-list in code): `Get-AntiPhishPolicy/Rule`,
`Get-HostedContentFilterPolicy/Rule`, `Get-HostedOutboundSpamFilterPolicy/Rule`, `Get-MalwareFilterPolicy/Rule`,
`Get-SafeLinksPolicy/Rule`, `Get-SafeAttachmentPolicy/Rule`, `Get-AtpPolicyForO365`, `Get-EOPProtectionPolicyRule`,
`Get-ATPProtectionPolicyRule`, `Get-TransportRule`, `Get-DkimSigningConfig`, `Get-AcceptedDomain`,
`Get-OrganizationConfig`, `Get-ExternalInOutlook`, `Get-ReportSubmissionPolicy`. Sovereign clouds: set
`GAPSIO_EXO_BASE_URL` ([operations](../operations.md)).

**What is evaluated.** The default policy of each type and every custom policy whose rule is enabled. Preset security
policies (Standard/Strict) and Built-in protection are managed by Microsoft and only listed. Each setting gets
*Strict*, *Standard*, *Below Standard*, *Unknown* (property missing or unexpected format) or *Needs MDO* (setting of
Defender for Office 365 in a tenant without it).

| Finding | Severity |
|---|---|
| Policy below Standard – one finding per policy, listing every setting below Standard | highest severity of those settings |
| Enabled mail flow rule that sets SCL -1 or the headers that skip Safe Links / Safe Attachments | High |
| Outbound policy with `AutoForwardingMode On` | High |
| Mailbox auditing switched off for the organisation (`AuditDisabled`) | High |
| Safe Links or Safe Attachments policy that covers no one (no rule, or only domains that are not accepted domains) | Medium (Low for other types) |
| Custom policy whose rule is switched off | Medium for Safe Links/Safe Attachments, else Low |
| Only Built-in protection for Safe Links/Safe Attachments; accepted domains not covered (when all rules target domains) | Medium |
| Accepted domains (except `*.onmicrosoft.com`) without DKIM signing | Medium |
| Outlook does not tag external senders | Low |

Findings have the category *Mail policies* (`MailPolicy`). Every setting value is part of the snapshot
(`mailPolicies`, `mailPolicySummary`) and of the change history, so a weakened policy shows up as a change. The page
**Policy baseline** shows one table per policy (setting, current, Standard, Strict, result) with a result filter and
CSV export.

**Failure is never fatal.** HTTP 401 (permission or role missing) stops the reads, 403 skips one cmdlet; either way the
run succeeds with a warning and the section says why. When nothing could be read the last values stay visible, marked
as stale, and are not compared.

## Findings, history and notifications

Office findings appear in the **Findings** list with the other modules: they can be assigned, accepted with a reason
and an expiry, and they count in the audit evidence view. Every run is compared with the previous one – new and
resolved findings are in the change history and can go to Teams or Power Automate like any other finding.

## Limits

- **Policy settings are not read by default.** Microsoft Graph has no API for Defender for Office 365 policies. Without
  the opt-in [policy baseline](#policy-baseline) Gapsio shows the effect of the policies (telemetry) and their changes
  (audit trail), not their configuration.
- **Values Microsoft does not enumerate** (`OrgLevelAction`, `AuthenticationDetails`) are matched tolerantly
  ("contains allow", `dmarc … fail`).
- **Own domains** are the sender domains seen in your outbound and intra-org mail of the last 30 days. A domain you
  never send from is not recognised as your own.
- **A policy change is rated by the value it sets**, not by comparison with the value before (the configuration is
  not readable). Removing a policy or rule is listed but not rated.
- **Teams tables** hold every message of conversations with external participants and internal messages that contain
  URLs – not all Teams traffic. They need Defender for Office 365 Plan 2. `MessageUrlInfo.ThreatTypes` is documented
  but does not resolve in practice; Gapsio takes the verdict from the message.
- **Quarantine, SharePoint malware and policy changes** come from `CloudAppEvents` and need the Microsoft 365 connector of Defender for
  Cloud Apps. The quarantine operation names and `NetworkMessageId` field follow the audit schema.
- **Click-to-alert correlation** matches `UrlClickEvents.AccountUpn` to `AlertEvidence.AccountUpn` within a 24-hour window
  and requires Defender XDR / MDE alert tables (`AlertInfo`, `AlertEvidence`).
- **Policy configuration** is read only by the opt-in [policy baseline](#policy-baseline) (feature `OfficePolicies`).
- Advanced Hunting keeps 30 days; the anti-phish and policy change histories are kept by Gapsio and grow from the
  first run.

## Enable and run

```powershell
./setup/Install-Gapsio.ps1 -ResourceGroup rg-gapsio -Features Hunting,Indicators,Coverage,Response,Agents,Office
```

(`OfficePreview` remains a valid alias for existing installations.) This sets `GAPSIO_MODULES=…,officepreview`. The module runs on its own timer (`CollectOfficePreview`) and with *Collect now*. Snapshot: `state/officepreview-latest.json`, change history `state/officepreview-changes.json`.

## Permissions

`ThreatHunting.Read.All` (feature `Hunting`) – nothing else. The licence figures in the overview come from the
Licensing module when it is enabled. The opt-in policy baseline additionally needs `Exchange.ManageAsApp` and the
Entra role Global Reader (feature `OfficePolicies`):

```powershell
./setup/Grant-GapsioPermissions.ps1 -PrincipalId <object ID> -Features Hunting,Office,OfficePolicies
```

`Install-Gapsio.ps1 -Features …,OfficePolicies` sets `GAPSIO_FEATURES=…,exo` and grants both.
