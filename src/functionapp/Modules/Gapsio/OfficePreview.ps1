# Gapsio – module "officepreview": Defender for Office 365 (all workloads: Exchange, Teams, SharePoint & OneDrive, Cross-workload) from Advanced Hunting.
#
# Every probe uses documented columns of the Defender XDR hunting schema (EmailEvents, EmailPostDeliveryEvents,
# EmailAttachmentInfo, EmailUrlInfo, UrlClickEvents, CloudAppEvents, MessageEvents, MessagePostDeliveryEvents,
# MessageUrlInfo, AlertInfo, AlertEvidence – learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables):
#   - ThreatTypes / LatestDeliveryLocation      mail Defender currently rates as phish or malware that is still in an inbox
#   - OrgLevelAction / OrgLevelPolicy           allows defined by the organisation (Tenant Allow/Block List, transport rules …)
#   - UserLevelAction / UserLevelPolicy         allows from the recipient's own mailbox policy (safe senders …) – not admin policies
#   - IsClickedThrough                          users who continued past the Safe Links warning
#   - AuthenticationDetails, EmailDirection     inbound mail that claims one of your own sender domains and fails DMARC; outbound compromise signals
#   - EmailActionPolicy / EmailAction           which protection acted on the mail
#   - EmailAttachmentInfo                       delivered high-risk file types (lure/executable/macro attachments)
#   - FileMalwareDetected + Share/Download      malicious files in SharePoint Online, OneDrive and Teams
#   - Cross-workload                            click-to-alert chains (UrlClickEvents -> AlertInfo) and email + Teams threat URL campaigns
# Teams (MessageEvents, MessagePostDeliveryEvents, MessageUrlInfo), SharePoint/audit (CloudAppEvents), attachments and
# alert tables are optional: a tenant without Defender for Office 365 Plan 2, Defender for Cloud Apps M365 connector, or
# MDE does not have every table – the probe is then "unavailable", not failed.
# A probe that fails is reported as failed – never as "no data". Values Microsoft does not enumerate (OrgLevelAction,
# AuthenticationDetails) are matched tolerantly. Policy configuration itself is not readable through Graph; changes to
# anti-phish policies come from the audit trail (OfficeAntiPhish.ps1).

function Invoke-GapsioOfficeHunting {
    # Advanced Hunting for the office module: throws on failure so a failed probe is never mistaken for an empty result.
    param([Parameter(Mandatory)][string]$Query, [string]$Context = 'office preview', [string]$Timespan = 'P30D')
    @(Invoke-GapsioHunting -Query $Query -Timespan $Timespan | Where-Object { $null -ne $_ })
}

$script:GapsioOfficeProbes = @(
    @{ key = 'threat_in_inbox'; title = 'Phish and malware still in inboxes'; workload = 'Email'; query = @'
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound"
| where ThreatTypes has "Phish" or ThreatTypes has "Malware"
| extend Now = tolower(LatestDeliveryLocation), First = tolower(DeliveryLocation)
| summarize messages = count(),
    inInbox = countif(Now startswith "inbox"),
    inboxPhish = countif(Now startswith "inbox" and ThreatTypes has "Phish"),
    inboxMalware = countif(Now startswith "inbox" and ThreatTypes has "Malware"),
    inboxRecipients = dcountif(RecipientEmailAddress, Now startswith "inbox"),
    deliveredThenRemoved = countif(First startswith "inbox" and isnotempty(Now) and not(Now startswith "inbox"))
'@ }
    @{ key = 'threat_allowed'; title = 'Threats delivered by an allow'; workload = 'Email'; query = @'
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound"
| where ThreatTypes has "Phish" or ThreatTypes has "Malware"
| extend OrgAllow = tolower(OrgLevelAction) has "allow", UserAllow = tolower(UserLevelAction) has "allow"
| where OrgAllow or UserAllow
| summarize messages = count(), delivered = countif(DeliveryAction =~ "Delivered"), byOrgPolicy = countif(OrgAllow), byMailboxPolicy = countif(UserAllow and not(OrgAllow)), recipients = dcount(RecipientEmailAddress)
'@ }
    @{ key = 'threat_allowed_policies'; title = 'Allows that delivered threats'; workload = 'Email'; many = 20; query = @'
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound"
| where ThreatTypes has "Phish" or ThreatTypes has "Malware"
| extend OrgAllow = tolower(OrgLevelAction) has "allow", UserAllow = tolower(UserLevelAction) has "allow"
| where OrgAllow or UserAllow
| extend Level = iff(OrgAllow, "Organisation", "Mailbox"), Policy = iff(OrgAllow, OrgLevelPolicy, UserLevelPolicy)
| summarize messages = count(), delivered = countif(DeliveryAction =~ "Delivered"), recipients = dcount(RecipientEmailAddress) by Level, Policy
| top 20 by messages desc
'@ }
    @{ key = 'safelinks_clicks'; title = 'Safe Links clicks'; workload = 'Safe Links'; query = @'
UrlClickEvents
| where Timestamp > ago(30d)
| summarize clicks = count(), threatClicks = countif(isnotempty(ThreatTypes)), clickedThrough = countif(IsClickedThrough == true),
    clickThroughUsers = dcountif(AccountUpn, IsClickedThrough == true), clickThroughUrls = dcountif(Url, IsClickedThrough == true)
'@ }
    @{ key = 'safelinks_by_workload'; title = 'Safe Links clicks by workload'; workload = 'Safe Links'; many = 10; query = @'
UrlClickEvents
| where Timestamp > ago(30d)
| summarize clicks = count(), threatClicks = countif(isnotempty(ThreatTypes)), clickedThrough = countif(IsClickedThrough == true) by Workload
| order by clicks desc
'@ }
    @{ key = 'own_domain_spoof'; title = 'Own sender domains failing DMARC'; workload = 'Email authentication'; query = @'
let own = EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection in ("Outbound", "Intra-org")
| where isnotempty(SenderFromDomain)
| summarize by Domain = tolower(SenderFromDomain);
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound"
| extend Domain = tolower(SenderFromDomain), Auth = tolower(AuthenticationDetails)
| where Domain in (own)
| extend DmarcFail = Auth matches regex "dmarc\"?\\s*[:=]\\s*\"?fail"
| summarize messages = count(), dmarcFail = countif(DmarcFail), dmarcFailDelivered = countif(DmarcFail and DeliveryAction =~ "Delivered"),
    domains = dcountif(Domain, DmarcFail), recipients = dcountif(RecipientEmailAddress, DmarcFail and DeliveryAction =~ "Delivered")
'@ }
    @{ key = 'post_delivery'; title = 'Post-delivery actions (ZAP, manual remediation)'; workload = 'Email'; query = @'
EmailPostDeliveryEvents
| where Timestamp > ago(30d)
| summarize events = count(), messages = dcount(NetworkMessageId), phishZap = countif(ActionType == "Phish ZAP"), malwareZap = countif(ActionType == "Malware ZAP"), manual = countif(ActionType == "Manual remediation")
'@ }
    @{ key = 'threat_trend_daily'; title = 'Threat trend (daily)'; workload = 'Dashboard'; many = 500; query = @'
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound"
| extend Threat = tolower(ThreatTypes)
| extend Bucket = case(Threat has "phish", "Phish", Threat has "malware", "Malware", Threat has "spam", "Spam", isempty(Threat), "None", "Other")
| where Bucket != "None"
| summarize events = count() by day = startofday(Timestamp), bucket = Bucket
| order by day asc
'@ }
    @{ key = 'action_trend_daily'; title = 'Delivery outcomes (daily)'; workload = 'Dashboard'; many = 500; query = @'
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound"
| extend Bucket = case(DeliveryLocation =~ "Quarantine", "Quarantine", DeliveryAction =~ "Blocked", "Block", DeliveryAction =~ "Junked", "Junk", DeliveryAction =~ "Delivered", "Allow", "Other")
| summarize events = count() by day = startofday(Timestamp), bucket = Bucket
| order by day asc
'@ }
    @{ key = 'threat_themes'; title = 'Threats by type and classification'; workload = 'Dashboard'; many = 20; query = @'
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound"
| where isnotempty(ThreatTypes)
| summarize events = count(), delivered = countif(DeliveryAction =~ "Delivered"), recipients = dcount(RecipientEmailAddress) by ThreatTypes, ThreatClassification
| top 20 by events desc
'@ }
    @{ key = 'policy_actions'; title = 'Which protection acted'; workload = 'Policy map'; many = 50; query = @'
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound"
| where isnotempty(EmailActionPolicy)
| summarize messages = count(), recipients = dcount(RecipientEmailAddress) by EmailActionPolicy, EmailAction
| top 50 by messages desc
'@ }
    @{ key = 'org_policies'; title = 'Organisation-level policies and their action'; workload = 'Policy map'; many = 50; query = @'
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound"
| where isnotempty(OrgLevelPolicy)
| summarize messages = count(), withThreat = countif(ThreatTypes has "Phish" or ThreatTypes has "Malware"), delivered = countif(DeliveryAction =~ "Delivered"), recipients = dcount(RecipientEmailAddress) by OrgLevelPolicy, OrgLevelAction
| top 50 by messages desc
'@ }
    @{ key = 'mailbox_policies'; title = 'Mailbox policies of recipients and their action'; workload = 'Policy map'; many = 50; query = @'
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound"
| where isnotempty(UserLevelPolicy)
| summarize messages = count(), withThreat = countif(ThreatTypes has "Phish" or ThreatTypes has "Malware"), delivered = countif(DeliveryAction =~ "Delivered"), recipients = dcount(RecipientEmailAddress) by UserLevelPolicy, UserLevelAction
| top 50 by messages desc
'@ }
    # --- Microsoft Teams (Defender for Office 365 Plan 2). The tables hold every message of conversations with
    # external participants and internal messages that contain URLs. A message can appear more than once (edits).
    @{ key = 'teams_threats'; title = 'Teams messages with a phishing or malware verdict'; workload = 'Teams'; optional = $true; query = @'
let removed = MessagePostDeliveryEvents
| where Timestamp > ago(30d)
| summarize by TeamsMessageId
| extend Removed = true;
MessageEvents
| where Timestamp > ago(30d)
| summarize arg_max(Timestamp, ThreatTypes, DeliveryAction, IsExternalThread, SenderEmailAddress) by TeamsMessageId
| extend Threat = tolower(ThreatTypes)
| extend IsThreat = Threat has "phish" or Threat has "malware"
| join kind=leftouter removed on TeamsMessageId
| extend Removed = coalesce(Removed, false)
| summarize messages = count(), threats = countif(IsThreat), phish = countif(Threat has "phish"), malware = countif(Threat has "malware"),
    blocked = countif(IsThreat and DeliveryAction =~ "Blocked"), delivered = countif(IsThreat and DeliveryAction =~ "Delivered"),
    stillThere = countif(IsThreat and DeliveryAction =~ "Delivered" and not(Removed)),
    external = countif(IsThreat and IsExternalThread == true), senders = dcountif(SenderEmailAddress, IsThreat)
'@ }
    @{ key = 'teams_post_delivery'; title = 'Teams post-delivery actions (ZAP, manual remediation)'; workload = 'Teams'; optional = $true; query = @'
MessagePostDeliveryEvents
| where Timestamp > ago(30d)
| summarize events = count(), messages = dcount(TeamsMessageId), phishZap = countif(ActionType == "Phish ZAP"), malwareZap = countif(ActionType == "Malware ZAP"),
    manual = countif(ActionType == "Manual remediation"), quarantined = countif(Action contains "quarantine")
'@ }
    @{ key = 'teams_threat_senders'; title = 'Senders of Teams messages with a threat verdict'; workload = 'Teams'; optional = $true; many = 20; query = @'
MessageEvents
| where Timestamp > ago(30d)
| where ThreatTypes has "Phish" or ThreatTypes has "Malware"
| summarize arg_max(Timestamp, ThreatTypes, DeliveryAction, IsExternalThread, SenderEmailAddress, SenderType) by TeamsMessageId
| summarize messages = count(), delivered = countif(DeliveryAction =~ "Delivered"), external = countif(IsExternalThread == true), lastSeen = max(Timestamp) by SenderEmailAddress, SenderType, ThreatTypes
| top 20 by messages desc
'@ }
    # The verdict comes from the message: MessageUrlInfo.ThreatTypes is documented but does not resolve in real tenants.
    @{ key = 'teams_url_domains'; title = 'Domains of URLs in Teams messages with a threat verdict'; workload = 'Teams'; optional = $true; many = 20; query = @'
MessageEvents
| where Timestamp > ago(30d)
| where ThreatTypes has "Phish" or ThreatTypes has "Malware"
| summarize arg_max(Timestamp, ThreatTypes) by TeamsMessageId
| join kind=inner (MessageUrlInfo | where Timestamp > ago(30d) | project TeamsMessageId, Url, UrlDomain) on TeamsMessageId
| summarize urls = dcount(Url), messages = dcount(TeamsMessageId) by UrlDomain, ThreatTypes
| top 20 by messages desc
'@ }
    # --- Quarantine (audit trail). Operation names start with "Quarantine" (QuarantineRelease, QuarantineReleaseRequest,
    # QuarantineReleaseRequestDeny, QuarantineDeleteMessage, QuarantinePreview, QuarantineExport, QuarantineViewHeader);
    # they are matched by their parts so older and newer spellings both count. RawEventData.NetworkMessageId links a
    # release to the mail in EmailEvents.
    @{ key = 'quarantine_actions'; title = 'Quarantine actions (audit trail)'; workload = 'Quarantine'; optional = $true; query = @'
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType startswith "Quarantine"
| extend Kind = case(ActionType contains "Deny", "Denied", ActionType contains "ReleaseRequest", "Requested", ActionType contains "Release", "Released",
    ActionType contains "Delete", "Deleted", ActionType contains "Export", "Exported", ActionType contains "Preview", "Previewed", ActionType contains "Header", "HeaderViewed", "Other")
| summarize events = count(), released = countif(Kind == "Released"), requested = countif(Kind == "Requested"), denied = countif(Kind == "Denied"),
    deleted = countif(Kind == "Deleted"), previewed = countif(Kind == "Previewed"), exported = countif(Kind == "Exported")
'@ }
    @{ key = 'quarantine_released'; title = 'Released from quarantine, with the verdict of the mail'; workload = 'Quarantine'; optional = $true; query = @'
let mail = EmailEvents
| where Timestamp > ago(30d)
| summarize arg_max(Timestamp, ThreatTypes) by NetworkMessageId
| project MailId = NetworkMessageId, ThreatTypes;
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType startswith "Quarantine" and ActionType contains "Release" and not(ActionType contains "Request")
| extend Raw = parse_json(tostring(RawEventData))
| extend NetworkMessageId = tostring(Raw.NetworkMessageId), Actor = coalesce(AccountDisplayName, AccountId, tostring(Raw.UserId))
| join kind=leftouter mail on $left.NetworkMessageId == $right.MailId
| extend Threat = tolower(ThreatTypes)
| summarize releases = count(), matched = countif(isnotempty(MailId)), phish = countif(Threat has "phish"), malware = countif(Threat has "malware"), spam = countif(Threat has "spam"), actors = dcount(Actor)
'@ }
    @{ key = 'quarantine_releasers'; title = 'Who released from quarantine'; workload = 'Quarantine'; optional = $true; many = 20; query = @'
let mail = EmailEvents
| where Timestamp > ago(30d)
| summarize arg_max(Timestamp, ThreatTypes) by NetworkMessageId
| project MailId = NetworkMessageId, ThreatTypes;
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType startswith "Quarantine" and ActionType contains "Release" and not(ActionType contains "Request")
| extend Raw = parse_json(tostring(RawEventData))
| extend NetworkMessageId = tostring(Raw.NetworkMessageId), Actor = coalesce(AccountDisplayName, AccountId, tostring(Raw.UserId))
    | join kind=leftouter mail on $left.NetworkMessageId == $right.MailId
    | extend Threat = tolower(ThreatTypes)
    | summarize releases = count(), phish = countif(Threat has "phish"), malware = countif(Threat has "malware"), lastRelease = max(Timestamp) by Actor
    | top 20 by releases desc
'@ }
    # --- SharePoint Online & OneDrive (malicious files detected and downloaded/shared via CloudAppEvents) ---
    @{ key = 'spo_malware'; title = 'Malware detected in SharePoint, OneDrive and Teams files'; workload = 'SharePoint & OneDrive'; optional = $true; query = @'
CloudAppEvents
| where Timestamp > ago(30d)
| where Application in ("Microsoft SharePoint Online", "Microsoft OneDrive for Business", "Microsoft Teams")
| where ActionType == "FileMalwareDetected"
| extend Raw = parse_json(tostring(RawEventData))
| extend FileName = coalesce(tostring(Raw.SourceFileName), tostring(Raw.ObjectId)), Site = coalesce(tostring(Raw.SiteUrl), tostring(Raw.ObjectId)), Actor = coalesce(AccountDisplayName, AccountId, tostring(Raw.UserId))
| summarize detections = count(), files = dcount(FileName), sites = dcount(Site), users = dcount(Actor),
    sharepoint = countif(Application == "Microsoft SharePoint Online"),
    onedrive = countif(Application == "Microsoft OneDrive for Business"),
    teams = countif(Application == "Microsoft Teams")
'@ }
    @{ key = 'spo_malware_files'; title = 'Malicious SharePoint, OneDrive and Teams files (detections, downloads, shares)'; workload = 'SharePoint & OneDrive'; optional = $true; many = 20; query = @'
let mal = CloudAppEvents
| where Timestamp > ago(30d)
| where Application in ("Microsoft SharePoint Online", "Microsoft OneDrive for Business", "Microsoft Teams")
| where ActionType == "FileMalwareDetected"
| extend Raw = parse_json(tostring(RawEventData))
| extend ObjectId = coalesce(tostring(Raw.ObjectId), tostring(Raw.SourceFileName)), FileName = coalesce(tostring(Raw.SourceFileName), tostring(Raw.ObjectId)), Site = coalesce(tostring(Raw.SiteUrl), tostring(Raw.ObjectId))
| summarize detections = count(), lastSeen = max(Timestamp) by ObjectId, FileName, Site, Application;
let activity = CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileDownloaded", "FileSyncDownloadedFull", "AnonymousLinkCreated", "SecureLinkCreated", "SharingSet")
| extend Raw = parse_json(tostring(RawEventData))
| extend ObjectId = coalesce(tostring(Raw.ObjectId), tostring(Raw.SourceFileName))
| summarize downloads = countif(ActionType in ("FileDownloaded", "FileSyncDownloadedFull")),
    shares = countif(ActionType in ("AnonymousLinkCreated", "SecureLinkCreated", "SharingSet")) by ObjectId;
mal
| join kind=leftouter activity on ObjectId
| extend downloads = coalesce(downloads, 0), shares = coalesce(shares, 0)
| project FileName, Site, Application, detections, downloads, shares, lastSeen
| top 20 by downloads desc, shares desc, detections desc
'@ }
    # --- Email attachments (high-risk file types delivered to mailboxes) ---
    @{ key = 'email_risky_attachments'; title = 'High-risk file types delivered by email'; workload = 'Email'; optional = $true; query = @'
let delivered = EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound" and DeliveryAction =~ "Delivered"
| project NetworkMessageId, RecipientEmailAddress, ThreatTypes;
EmailAttachmentInfo
| where Timestamp > ago(30d)
| join kind=inner delivered on NetworkMessageId
| extend ext = tolower(extract("\\.([a-z0-9]+)$", 1, FileName))
| extend IsExecOrLure = ext in ("html", "htm", "svg", "iso", "img", "vhd", "vhdx", "lnk", "one", "hta", "js", "jse", "vbs", "vbe", "wsf", "ps1", "bat", "cmd", "scr", "exe", "dll", "msi"),
    IsMacro = ext in ("docm", "xlsm", "pptm", "xlam", "dotm")
| summarize attachments = count(), messages = dcount(NetworkMessageId), recipients = dcount(RecipientEmailAddress),
    execOrLure = countif(IsExecOrLure), macroOffice = countif(IsMacro),
    withThreat = countif(ThreatTypes has "Phish" or ThreatTypes has "Malware")
'@ }
    @{ key = 'email_risky_attachments_top'; title = 'Top risky attachment extensions delivered by email'; workload = 'Email'; optional = $true; many = 20; query = @'
let delivered = EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound" and DeliveryAction =~ "Delivered"
| project NetworkMessageId, RecipientEmailAddress, ThreatTypes;
EmailAttachmentInfo
| where Timestamp > ago(30d)
| join kind=inner delivered on NetworkMessageId
| extend ext = tolower(extract("\\.([a-z0-9]+)$", 1, FileName))
| extend IsExecOrLure = ext in ("html", "htm", "svg", "iso", "img", "vhd", "vhdx", "lnk", "one", "hta", "js", "jse", "vbs", "vbe", "wsf", "ps1", "bat", "cmd", "scr", "exe", "dll", "msi"),
    IsMacro = ext in ("docm", "xlsm", "pptm", "xlam", "dotm")
| where IsExecOrLure or IsMacro or (ThreatTypes has "Phish" or ThreatTypes has "Malware")
| summarize attachments = count(), messages = dcount(NetworkMessageId), recipients = dcount(RecipientEmailAddress),
    withThreat = countif(ThreatTypes has "Phish" or ThreatTypes has "Malware") by ext
| top 20 by attachments desc
'@ }
    # --- Outbound threats (compromised internal accounts sending phish, malware or spam) ---
    @{ key = 'outbound_threats'; title = 'Outbound mail with a threat verdict (compromised-account signal)'; workload = 'Email'; query = @'
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Outbound"
| where ThreatTypes has "Phish" or ThreatTypes has "Malware" or ThreatTypes has "Spam"
| summarize messages = count(),
    phish = countif(ThreatTypes has "Phish"),
    malware = countif(ThreatTypes has "Malware"),
    spam = countif(ThreatTypes has "Spam"),
    delivered = countif(DeliveryAction =~ "Delivered"),
    blocked = countif(DeliveryAction =~ "Blocked"),
    senders = dcount(SenderFromAddress)
'@ }
    @{ key = 'outbound_threat_senders'; title = 'Internal senders of outbound threat mail'; workload = 'Email'; many = 20; query = @'
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Outbound"
| where ThreatTypes has "Phish" or ThreatTypes has "Malware" or ThreatTypes has "Spam"
| summarize messages = count(),
    phish = countif(ThreatTypes has "Phish"),
    malware = countif(ThreatTypes has "Malware"),
    spam = countif(ThreatTypes has "Spam"),
    delivered = countif(DeliveryAction =~ "Delivered"),
    lastSeen = max(Timestamp) by SenderFromAddress
| top 20 by messages desc
'@ }
    # --- Cross-workload: risky Safe Links click followed by High/Medium Defender alert within 24h ---
    @{ key = 'click_then_endpoint'; title = 'Risky link clicks followed by Defender alerts within 24 hours'; workload = 'Cross-workload'; optional = $true; query = @'
let clicks = UrlClickEvents
| where Timestamp > ago(30d)
| where isnotempty(ThreatTypes) and (IsClickedThrough == true or ActionType =~ "ClickAllowed")
| where isnotempty(AccountUpn)
| project User = tolower(AccountUpn), ClickTime = Timestamp;
let alerts = AlertEvidence
| where Timestamp > ago(30d)
| where isnotempty(AccountUpn)
| extend User = tolower(AccountUpn)
| join kind=inner (AlertInfo | where Timestamp > ago(30d) | where Severity in ("High", "Medium") | project AlertId, AlertSeverity = Severity, AlertTime = Timestamp) on AlertId
| project User, AlertId, DeviceName, AlertSeverity, AlertTime;
clicks
| join kind=inner alerts on User
| where AlertTime between (ClickTime .. (ClickTime + 24h))
| summarize chains = dcount(AlertId), users = dcount(User), devices = dcountif(DeviceName, isnotempty(DeviceName)), highAlerts = dcountif(AlertId, AlertSeverity == "High")
'@ }
    @{ key = 'click_then_endpoint_list'; title = 'Click-to-alert chains (UrlClickEvents -> Defender alerts)'; workload = 'Cross-workload'; optional = $true; many = 20; query = @'
let clicks = UrlClickEvents
| where Timestamp > ago(30d)
| where isnotempty(ThreatTypes) and (IsClickedThrough == true or ActionType =~ "ClickAllowed")
| where isnotempty(AccountUpn)
| project User = tolower(AccountUpn), Workload, ThreatTypes, Url, ClickTime = Timestamp;
let alerts = AlertEvidence
| where Timestamp > ago(30d)
| where isnotempty(AccountUpn)
| extend User = tolower(AccountUpn)
| join kind=inner (AlertInfo | where Timestamp > ago(30d) | where Severity in ("High", "Medium") | project AlertId, AlertTitle = Title, AlertSeverity = Severity, ServiceSource, AlertTime = Timestamp) on AlertId
| project User, AlertId, DeviceName, AlertTitle, AlertSeverity, ServiceSource, AlertTime;
clicks
| join kind=inner alerts on User
| where AlertTime between (ClickTime .. (ClickTime + 24h))
| summarize arg_max(ClickTime, Workload, DeviceName, AlertTitle, AlertSeverity, ServiceSource, AlertTime, ThreatTypes, Url) by AlertId, User
| project User, Workload, DeviceName, AlertTitle, AlertSeverity, ServiceSource, ClickTime, AlertTime, ThreatTypes, Url
| top 20 by AlertTime desc
'@ }
    # --- Cross-workload: threat domains seen across both inbound email and Teams ---
    @{ key = 'url_cross_workload'; title = 'Threat URL domains appearing in both email and Teams'; workload = 'Cross-workload'; optional = $true; many = 20; query = @'
let mailUrls = EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound" and (ThreatTypes has "Phish" or ThreatTypes has "Malware")
| join kind=inner (EmailUrlInfo | where Timestamp > ago(30d) | where isnotempty(UrlDomain) | project NetworkMessageId, UrlDomain = tolower(UrlDomain)) on NetworkMessageId
| summarize emailMessages = dcount(NetworkMessageId), emailDelivered = dcountif(NetworkMessageId, DeliveryAction =~ "Delivered"), mailLast = max(Timestamp) by UrlDomain;
let teamsUrls = MessageEvents
| where Timestamp > ago(30d)
| where ThreatTypes has "Phish" or ThreatTypes has "Malware"
| summarize arg_max(Timestamp, DeliveryAction) by TeamsMessageId
| join kind=inner (MessageUrlInfo | where Timestamp > ago(30d) | where isnotempty(UrlDomain) | project TeamsMessageId, UrlDomain = tolower(UrlDomain)) on TeamsMessageId
| summarize teamsMessages = dcount(TeamsMessageId), teamsDelivered = dcountif(TeamsMessageId, DeliveryAction =~ "Delivered"), teamsLast = max(Timestamp) by UrlDomain;
mailUrls
| join kind=inner teamsUrls on UrlDomain
| extend lastSeen = iff(mailLast > teamsLast, mailLast, teamsLast)
| project UrlDomain, emailMessages, teamsMessages, emailDelivered, teamsDelivered, lastSeen
| top 20 by (emailMessages + teamsMessages) desc
'@ }
)

function Get-GapsioOfficeFindings {
    <#
    .SYNOPSIS
    Findings from the probe results (hashtable key -> rows). Only results of probes that ran successfully are passed in.
    #>
    param([hashtable]$Results)
    $f = [System.Collections.Generic.List[object]]::new()
    $T = { param($en, $de) New-GapsioText -En $en -De $de }
    $one = { param($k) if ($Results.ContainsKey($k)) { @($Results[$k])[0] } else { $null } }

    $x = & $one 'threat_in_inbox'
    if ($x -and [int]$x.inInbox -gt 0) {
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'Office' -Title (& $T "$([int]$x.inInbox) message(s) rated phish or malware are still in inboxes" "$([int]$x.inInbox) als Phishing oder Malware bewertete Nachricht(en) liegen noch in Posteingängen") `
                    -Detail (& $T "Defender for Office 365 currently rates these inbound messages as phishing ($([int]$x.inboxPhish)) or malware ($([int]$x.inboxMalware)), but their last known location is the inbox of $([int]$x.inboxRecipients) recipient(s) (30 days). ZAP did not remove them, or an allow or the recipient kept them there." `
                        "Defender for Office 365 bewertet diese eingehenden Nachrichten aktuell als Phishing ($([int]$x.inboxPhish)) oder Malware ($([int]$x.inboxMalware)), ihr letzter bekannter Ort ist aber der Posteingang von $([int]$x.inboxRecipients) Empfänger(n) (30 Tage). ZAP hat sie nicht entfernt, oder ein Allow bzw. der Empfänger hat sie dort gehalten.") `
                    -Recommendation (& $T 'Remediate the messages in Threat Explorer (soft delete), check that zero-hour auto purge is on in the anti-spam and anti-malware policies, and look at the allows below.' 'Die Nachrichten im Threat Explorer bereinigen (Soft Delete), prüfen, dass Zero-hour Auto Purge in den Anti-Spam- und Anti-Malware-Richtlinien aktiv ist, und die Allows unten ansehen.') -Subject 'office.threat_in_inbox' -StableKey))
    }
    $x = & $one 'threat_allowed'
    if ($x -and [int]$x.messages -gt 0) {
        $top = (@(@($Results['threat_allowed_policies']) | Where-Object { $_ } | Select-Object -First 5 | ForEach-Object { "$(if ($_.Policy) { $_.Policy } else { '(unnamed)' }) [$($_.Level)]: $([int]$_.messages)" })) -join '; '
        $f.Add((New-GapsioFinding -Severity $(if ([int]$x.delivered -gt 0) { 'High' } else { 'Medium' }) -Category 'Office' -Title (& $T "Allows let $([int]$x.messages) message(s) with a threat verdict through" "Allows haben $([int]$x.messages) Nachricht(en) mit Bedrohungsurteil durchgelassen") `
                    -Detail (& $T "$([int]$x.byOrgPolicy) through an organisation-level allow, $([int]$x.byMailboxPolicy) through the recipient's own mailbox policy (such as safe senders); $([int]$x.delivered) were delivered to $([int]$x.recipients) recipient(s) (30 days).$(if ($top) { " Top: $top." })" `
                        "$([int]$x.byOrgPolicy) über ein Allow auf Organisationsebene, $([int]$x.byMailboxPolicy) über die eigene Postfachregel des Empfängers (z. B. sichere Absender); $([int]$x.delivered) wurden an $([int]$x.recipients) Empfänger zugestellt (30 Tage).$(if ($top) { " Top: $top." })") `
                    -Recommendation (& $T 'Review the allow entries: Tenant Allow/Block List entries should expire, transport rules should not skip filtering for whole domains, and safe sender lists should not override phishing verdicts.' 'Die Allow-Einträge prüfen: Einträge der Tenant Allow/Block List sollten ablaufen, Transportregeln nicht die Filterung ganzer Domänen überspringen und Listen sicherer Absender keine Phishing-Urteile übersteuern.') -Subject 'office.threat_allowed' -StableKey))
    }
    $x = & $one 'safelinks_clicks'
    if ($x -and [int]$x.clickedThrough -gt 0) {
        $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'Office' -Title (& $T "Users clicked through the Safe Links warning $([int]$x.clickedThrough) time(s)" "Benutzer haben die Safe-Links-Warnung $([int]$x.clickedThrough)-mal übergangen") `
                    -Detail (& $T "$([int]$x.clickThroughUsers) user(s) chose `“Continue anyway`” for $([int]$x.clickThroughUrls) URL(s) in 30 days." "$([int]$x.clickThroughUsers) Benutzer haben in 30 Tagen bei $([int]$x.clickThroughUrls) URL(s) `„Trotzdem fortfahren`“ gewählt.") `
                    -Recommendation (& $T 'Switch off “Let users click through to the original URL” in the Safe Links policies.' '„Benutzern das Durchklicken zur ursprünglichen URL erlauben“ in den Safe-Links-Richtlinien ausschalten.') -Subject 'office.safelinks_clickthrough' -StableKey))
    }
    $x = & $one 'own_domain_spoof'
    if ($x -and [int]$x.dmarcFailDelivered -gt 0) {
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'Office' -Title (& $T "$([int]$x.dmarcFailDelivered) message(s) spoofing your own domains were delivered" "$([int]$x.dmarcFailDelivered) Nachricht(en) mit gefälschter eigener Domäne wurden zugestellt") `
                    -Detail (& $T "Inbound mail with one of your own sender domains ($([int]$x.domains)) in the From header failed DMARC and was still delivered to $([int]$x.recipients) recipient(s) (30 days). Own domains are the ones seen in your outbound mail." `
                        "Eingehende Mail mit einer Ihrer eigenen Absenderdomänen ($([int]$x.domains)) im From-Header ist an DMARC gescheitert und wurde trotzdem an $([int]$x.recipients) Empfänger zugestellt (30 Tage). Eigene Domänen sind die, die in Ihrer ausgehenden Mail vorkommen.") `
                    -Recommendation (& $T 'Check what delivered them (connectors, transport rules, allows), honour the DMARC policy in the anti-phishing policy and move your own domains to p=reject.' 'Prüfen, was sie zugestellt hat (Connectors, Transportregeln, Allows), die DMARC-Richtlinie in der Anti-Phishing-Richtlinie beachten und die eigenen Domänen auf p=reject stellen.') -Subject 'office.own_domain_spoof' -StableKey))
    }
    $x = & $one 'teams_threats'
    if ($x -and [int]$x.stillThere -gt 0) {
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'Office' -Title (& $T "$([int]$x.stillThere) Teams message(s) rated phishing or malware were delivered and not removed" "$([int]$x.stillThere) als Phishing oder Malware bewertete Teams-Nachricht(en) wurden zugestellt und nicht entfernt") `
                    -Detail (& $T "Defender for Office 365 rates $([int]$x.threats) Teams message(s) from $([int]$x.senders) sender(s) as phishing ($([int]$x.phish)) or malware ($([int]$x.malware)) in 30 days. $([int]$x.blocked) were blocked, $([int]$x.delivered) delivered; for $([int]$x.stillThere) of the delivered ones no post-delivery action (ZAP, manual remediation) is recorded. $([int]$x.external) are in conversations with external participants." `
                        "Defender for Office 365 bewertet in 30 Tagen $([int]$x.threats) Teams-Nachricht(en) von $([int]$x.senders) Absender(n) als Phishing ($([int]$x.phish)) oder Malware ($([int]$x.malware)). $([int]$x.blocked) wurden blockiert, $([int]$x.delivered) zugestellt; bei $([int]$x.stillThere) der zugestellten ist keine Aktion nach der Zustellung (ZAP, manuelle Bereinigung) verzeichnet. $([int]$x.external) liegen in Unterhaltungen mit externen Teilnehmern.") `
                    -Recommendation (& $T 'Remove the messages (Teams message entity in the Defender portal), check that zero-hour auto purge for Teams is on in the Teams protection policy, and review who may start chats from outside the organisation (external access, unmanaged accounts).' 'Die Nachrichten entfernen (Teams-Nachrichtenentität im Defender-Portal), prüfen, dass Zero-hour Auto Purge für Teams in der Teams-Schutzrichtlinie aktiv ist, und klären, wer von außen Chats beginnen darf (externer Zugriff, nicht verwaltete Konten).') -Subject 'office.teams_threat_delivered' -StableKey))
    }
    $x = & $one 'quarantine_released'
    if ($x -and ([int]$x.phish + [int]$x.malware) -gt 0) {
        $n = [int]$x.phish + [int]$x.malware
        $top = (@(@($Results['quarantine_releasers']) | Where-Object { $_ -and ([int]$_.phish + [int]$_.malware) -gt 0 } | Select-Object -First 5 | ForEach-Object { "$(if ($_.Actor) { $_.Actor } else { '(unknown)' }): $([int]$_.phish + [int]$_.malware)" })) -join '; '
        $f.Add((New-GapsioFinding -Severity $(if ([int]$x.malware -gt 0) { 'High' } else { 'Medium' }) -Category 'Office' -Title (& $T "$n message(s) with a phishing or malware verdict were released from quarantine" "$n Nachricht(en) mit Phishing- oder Malware-Urteil wurden aus der Quarantäne freigegeben") `
                    -Detail (& $T "$([int]$x.releases) release(s) by $([int]$x.actors) account(s) in 30 days; $([int]$x.matched) could be matched to mail telemetry, of those $([int]$x.phish) are rated phishing and $([int]$x.malware) malware.$(if ($top) { " Released by: $top." }) A release can be the correct handling of a false positive – or a threat that now sits in a mailbox." `
                        "$([int]$x.releases) Freigabe(n) durch $([int]$x.actors) Konto/Konten in 30 Tagen; $([int]$x.matched) ließen sich der Mail-Telemetrie zuordnen, davon sind $([int]$x.phish) als Phishing und $([int]$x.malware) als Malware bewertet.$(if ($top) { " Freigegeben von: $top." }) Eine Freigabe kann der richtige Umgang mit einem Fehlalarm sein – oder eine Bedrohung, die jetzt in einem Postfach liegt.") `
                    -Recommendation (& $T 'Review each release in the audit trail and in Threat Explorer. Report false positives to Microsoft instead of only releasing them, and use quarantine policies that let users request the release of phishing, not release it themselves.' 'Jede Freigabe im Audit-Trail und im Threat Explorer prüfen. Fehlalarme an Microsoft melden, statt sie nur freizugeben, und Quarantänerichtlinien nutzen, mit denen Benutzer die Freigabe von Phishing nur anfordern, nicht selbst durchführen können.') -Subject 'office.quarantine_threat_released' -StableKey))
    }

    # --- SharePoint Online & OneDrive malware exposure ---
    $x = & $one 'spo_malware'
    if ($x -and [int]$x.detections -gt 0) {
        $files = @($Results['spo_malware_files'] | Where-Object { $_ })
        $exposed = @($files | Where-Object { ([int]$_.downloads + [int]$_.shares) -gt 0 })
        $top = (@($files | Select-Object -First 4 | ForEach-Object { "$($_.FileName) ($($_.Application): $([int]$_.downloads) dl / $([int]$_.shares) shares)" })) -join '; '
        if ($exposed.Count -gt 0) {
            $f.Add((New-GapsioFinding -Severity 'High' -Category 'Office' `
                        -Title (& $T "$($exposed.Count) malicious SharePoint, OneDrive or Teams file(s) were downloaded or shared" "$($exposed.Count) schädliche SharePoint-, OneDrive- oder Teams-Datei(en) wurden heruntergeladen oder geteilt") `
                        -Detail (& $T "$([int]$x.detections) malware detection(s) across $([int]$x.files) file(s) in SharePoint ($([int]$x.sharepoint)), OneDrive ($([int]$x.onedrive)) and Teams ($([int]$x.teams)) over 30 days; $($exposed.Count) file(s) show subsequent downloads or sharing links.$(if ($top) { " Top: $top." })" `
                            "$([int]$x.detections) Malware-Erkennung(en) in $([int]$x.files) Datei(en) in SharePoint ($([int]$x.sharepoint)), OneDrive ($([int]$x.onedrive)) und Teams ($([int]$x.teams)) in 30 Tagen; bei $($exposed.Count) Datei(en) folgten Downloads oder Freigabelinks.$(if ($top) { " Top: $top." })") `
                        -Recommendation (& $T 'Verify Safe Attachments for SharePoint, OneDrive, and Microsoft Teams is enabled (AtpPolicyForO365), revoke external sharing links and audit devices/accounts that downloaded the files.' 'Prüfen, dass Safe Attachments für SharePoint, OneDrive und Microsoft Teams aktiv ist (AtpPolicyForO365), externe Freigabelinks widerrufen und Geräte sowie Konten prüfen, die die Dateien heruntergeladen haben.') `
                        -Subject 'office.spo_malware_exposed' -StableKey))
        }
        else {
            $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'Office' `
                        -Title (& $T "$([int]$x.files) malicious file(s) detected in SharePoint, OneDrive or Teams" "$([int]$x.files) schädliche Datei(en) in SharePoint, OneDrive oder Teams erkannt") `
                        -Detail (& $T "$([int]$x.detections) FileMalwareDetected event(s) across $([int]$x.sites) site(s) and $([int]$x.users) user(s) (SharePoint: $([int]$x.sharepoint), OneDrive: $([int]$x.onedrive), Teams: $([int]$x.teams)) in 30 days; no subsequent downloads or shares recorded.$(if ($top) { " Files: $top." })" `
                            "$([int]$x.detections) FileMalwareDetected-Ereignis(se) auf $([int]$x.sites) Website(s) und bei $([int]$x.users) Benutzer(n) (SharePoint: $([int]$x.sharepoint), OneDrive: $([int]$x.onedrive), Teams: $([int]$x.teams)) in 30 Tagen; keine nachfolgenden Downloads oder Freigaben verzeichnet.$(if ($top) { " Dateien: $top." })") `
                        -Recommendation (& $T 'Confirm Safe Attachments for SharePoint, OneDrive, and Microsoft Teams blocks file downloads and investigate how the malware was uploaded.' 'Bestätigen, dass Safe Attachments für SharePoint, OneDrive und Microsoft Teams Downloads blockiert, und den Upload-Weg der Malware untersuchen.') `
                        -Subject 'office.spo_malware_exposed' -StableKey))
        }
    }

    # --- High-risk attachment types delivered by email ---
    $x = & $one 'email_risky_attachments'
    if ($x -and (([int]$x.execOrLure + [int]$x.withThreat) -gt 0)) {
        $topExt = (@($Results['email_risky_attachments_top'] | Where-Object { $_ } | Select-Object -First 5 | ForEach-Object { ".$($_.ext): $([int]$_.attachments)" })) -join ', '
        $sev = if ([int]$x.withThreat -gt 0) { 'High' } else { 'Medium' }
        $f.Add((New-GapsioFinding -Severity $sev -Category 'Office' `
                    -Title (& $T "$([int]$x.execOrLure) high-risk attachment(s) were delivered by email" "$([int]$x.execOrLure) Hochrisiko-Anhang/-Anhänge wurden per E-Mail zugestellt") `
                    -Detail (& $T "$([int]$x.execOrLure) executable, HTML/SVG lure, ISO/OneNote or script attachment(s) plus $([int]$x.macroOffice) macro-enabled Office file(s) reached $([int]$x.recipients) recipient(s) across $([int]$x.messages) delivered inbound mail(s) (30 days); $([int]$x.withThreat) carried a phishing or malware verdict.$(if ($topExt) { " Top extensions: $topExt." })" `
                        "$([int]$x.execOrLure) ausführbare, HTML-/SVG-Köder-, ISO-/OneNote- oder Skript-Anhang/-Anhänge sowie $([int]$x.macroOffice) Makro-Office-Datei(en) erreichten $([int]$x.recipients) Empfänger in $([int]$x.messages) zugestellten Mails (30 Tage); $([int]$x.withThreat) davon mit Phishing- oder Malware-Urteil.$(if ($topExt) { " Häufigste Endungen: $topExt." })") `
                    -Recommendation (& $T 'Enable and expand the Common Attachments Filter in anti-malware policies (block .html, .svg, .iso, .lnk, .one, script types) and enforce Safe Attachments in Block/Dynamic Delivery mode.' 'Den Filter für gängige Anlagentypen in den Anti-Malware-Richtlinien aktivieren und erweitern (.html, .svg, .iso, .lnk, .one, Skripttypen blockieren) sowie Safe Attachments im Modus Blockieren oder Dynamische Zustellung erzwingen.') `
                    -Subject 'office.risky_attachments_delivered' -StableKey))
    }

    # --- Outbound threats (compromised internal accounts) ---
    $x = & $one 'outbound_threats'
    if ($x -and ([int]$x.phish -gt 0 -or [int]$x.malware -gt 0 -or ([int]$x.spam -gt 0 -and [int]$x.delivered -gt 0))) {
        $topS = (@($Results['outbound_threat_senders'] | Where-Object { $_ } | Select-Object -First 4 | ForEach-Object { "$($_.SenderFromAddress): $([int]$_.messages)" })) -join '; '
        $sev = if ([int]$x.phish -gt 0 -or [int]$x.malware -gt 0) { 'High' } else { 'Medium' }
        $f.Add((New-GapsioFinding -Severity $sev -Category 'Office' `
                    -Title (& $T "$([int]$x.messages) outbound mail(s) with a threat verdict from $([int]$x.senders) internal sender(s)" "$([int]$x.messages) ausgehende Mail(s) mit Bedrohungsurteil von $([int]$x.senders) internem/n Absender(n)") `
                    -Detail (& $T "Outbound mail rated phishing ($([int]$x.phish)), malware ($([int]$x.malware)) or spam ($([int]$x.spam)) in 30 days; $([int]$x.delivered) delivered, $([int]$x.blocked) blocked.$(if ($topS) { " Senders: $topS." })" `
                        "Ausgehende Mail mit Bewertung Phishing ($([int]$x.phish)), Malware ($([int]$x.malware)) oder Spam ($([int]$x.spam)) in 30 Tagen; $([int]$x.delivered) zugestellt, $([int]$x.blocked) blockiert.$(if ($topS) { " Absender: $topS." })") `
                    -Recommendation (& $T 'Treat outbound phish/malware as a compromised account indicator: revoke sessions, inspect mailbox forwarding/inbox rules and tighten outbound spam policy limits and notifications.' 'Ausgehendes Phishing/Malware als Hinweis auf ein kompromittiertes Konto behandeln: Sitzungen widerrufen, Weiterleitungs-/Posteingangsregeln prüfen und Outbound-Spam-Limits sowie Benachrichtigungen verschärfen.') `
                    -Subject 'office.outbound_threats' -StableKey))
    }

    # --- Cross-workload: risky Safe Links click followed by endpoint/identity Defender alert ---
    $x = & $one 'click_then_endpoint'
    if ($x -and [int]$x.chains -gt 0) {
        $chains = @($Results['click_then_endpoint_list'] | Where-Object { $_ })
        $ex = (@($chains | Select-Object -First 3 | ForEach-Object { "$($_.User) -> $($_.AlertTitle) [$($_.AlertSeverity)]" })) -join '; '
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'Office' `
                    -Title (& $T "$([int]$x.chains) risky link click(s) were followed by Defender alerts within 24 hours" "$([int]$x.chains) riskante Link-Klicks führten binnen 24 Stunden zu Defender-Alerts") `
                    -Detail (& $T "$([int]$x.users) user(s) clicked a threat URL (click-through or allowed) and triggered $([int]$x.chains) High/Medium Defender alert(s) ($([int]$x.highAlerts) High) across $([int]$x.devices) device(s) within 24 hours.$(if ($ex) { " Examples: $ex." })" `
                        "$([int]$x.users) Benutzer klickten eine Bedrohungs-URL (Durchklick oder erlaubt) und lösten innerhalb von 24 Stunden $([int]$x.chains) High-/Medium-Defender-Alert(s) ($([int]$x.highAlerts) High) auf $([int]$x.devices) Gerät(en) aus.$(if ($ex) { " Beispiele: $ex." })") `
                    -Recommendation (& $T 'Triage the linked incidents across email/Teams, identity and endpoint together; disable Safe Links click-through and isolate affected devices or sessions if compromise is confirmed.' 'Die verknüpften Vorfälle über E-Mail/Teams, Identität und Endpoint gemeinsam bearbeiten; Safe-Links-Durchklick deaktivieren und betroffene Geräte bzw. Sitzungen isolieren.') `
                    -Subject 'office.click_then_alert' -StableKey))
    }

    # --- Cross-workload: same threat URL domain in both inbound email and Teams ---
    $crossUrls = @($Results['url_cross_workload'] | Where-Object { $_ })
    if ($crossUrls.Count -gt 0) {
        $topD = (@($crossUrls | Select-Object -First 4 | ForEach-Object { "$($_.UrlDomain) (mail:$($_.emailMessages)/teams:$($_.teamsMessages))" })) -join ', '
        $f.Add((New-GapsioFinding -Severity 'High' -Category 'Office' `
                    -Title (& $T "$($crossUrls.Count) threat domain(s) appeared across both email and Teams" "$($crossUrls.Count) Bedrohungsdomäne(n) traten sowohl in E-Mail als auch in Teams auf") `
                    -Detail (& $T "The same phishing or malware URL domains reached both inbound mail and Microsoft Teams messages in 30 days: $topD." `
                        "Dieselben Phishing- oder Malware-URL-Domänen erreichten in 30 Tagen sowohl eingehende E-Mails als auch Microsoft-Teams-Nachrichten: $topD.") `
                    -Recommendation (& $T 'Block the domains in the Tenant Allow/Block List, purge remaining messages in both Exchange and Teams and check whether Safe Links and ZAP cover both workloads.' 'Die Domänen in der Tenant Allow/Block List blockieren, verbleibende Nachrichten in Exchange und Teams bereinigen und prüfen, ob Safe Links und ZAP beide Workloads abdecken.') `
                    -Subject 'office.cross_workload_campaign' -StableKey))
    }

    # --- Safe Links workload coverage gaps (Email active, Teams/Office telemetry missing) ---
    if ($Results.ContainsKey('safelinks_by_workload')) {
        $wl = @($Results['safelinks_by_workload'] | Where-Object { $_ })
        $emailClicks = 0; $teamsClicks = 0; $officeClicks = 0
        foreach ($w in $wl) {
            $name = ([string]$w.Workload).ToLowerInvariant()
            if ($name -eq 'email') { $emailClicks += [int]$w.clicks }
            elseif ($name -eq 'teams') { $teamsClicks += [int]$w.clicks }
            elseif ($name -eq 'office') { $officeClicks += [int]$w.clicks }
        }
        $tt = & $one 'teams_threats'
        if ($emailClicks -gt 0 -and $tt -and [int]$tt.messages -gt 0 -and $teamsClicks -eq 0) {
            $f.Add((New-GapsioFinding -Severity 'Medium' -Category 'Office' `
                        -Title (& $T 'No Safe Links telemetry for Teams despite active Teams traffic' 'Keine Safe-Links-Telemetrie für Teams trotz aktivem Teams-Verkehr') `
                        -Detail (& $T "Safe Links recorded $emailClicks click(s) in Email and $($tt.messages) Teams messages exist in the 30-day window, but UrlClickEvents shows 0 clicks for Workload=Teams. Safe Links for Teams may be switched off." `
                            "Safe Links verzeichnet $emailClicks Klick(s) in E-Mail und es liegen $($tt.messages) Teams-Nachrichten im 30-Tage-Fenster vor, aber UrlClickEvents zeigt 0 Klicks für Workload=Teams. Safe Links für Teams ist möglicherweise ausgeschaltet.") `
                        -Recommendation (& $T 'Verify EnableSafeLinksForTeams is enabled in your active Safe Links policies and Standard/Strict presets.' 'Prüfen, ob EnableSafeLinksForTeams in den aktiven Safe-Links-Richtlinien sowie Standard-/Strict-Presets eingeschaltet ist.') `
                        -Subject 'office.safelinks_teams_gap' -StableKey))
        }
        if ($emailClicks -gt 0 -and $officeClicks -eq 0) {
            $f.Add((New-GapsioFinding -Severity 'Low' -Category 'Office' `
                        -Title (& $T 'No Safe Links telemetry for Office desktop and web apps' 'Keine Safe-Links-Telemetrie für Office-Desktop- und Web-Apps') `
                        -Detail (& $T "Safe Links recorded $emailClicks click(s) in Email over 30 days, but UrlClickEvents shows 0 clicks for Workload=Office (Word, Excel, PowerPoint). EnableSafeLinksForOffice may be switched off." `
                            "Safe Links verzeichnet in 30 Tagen $emailClicks Klick(s) in E-Mail, aber UrlClickEvents zeigt 0 Klicks für Workload=Office (Word, Excel, PowerPoint). EnableSafeLinksForOffice ist möglicherweise deaktiviert.") `
                        -Recommendation (& $T 'Verify EnableSafeLinksForOffice is enabled in your active Safe Links policies so links opened directly from Office documents are rewritten and scanned at click time.' 'Prüfen, ob EnableSafeLinksForOffice in den aktiven Safe-Links-Richtlinien aktiv ist, damit Links direkt aus Office-Dokumenten beim Klick geprüft werden.') `
                        -Subject 'office.safelinks_office_gap' -StableKey))
        }
    }
    @($f.ToArray())
}

function Invoke-GapsioOfficePreviewCollection {
    <#
    .SYNOPSIS
    Full run of the office module: probes, findings, anti-phish drift; writes the snapshot with change history and run
    index like the other modules (state/officepreview-latest.json).
    #>
    Reset-GapsioWarnings
    $started = [DateTime]::UtcNow
    $rows = [System.Collections.Generic.List[object]]::new()
    $results = @{}
    $findings = [System.Collections.Generic.List[object]]::new()
    $ok = 0; $errors = 0; $unavailable = 0
    $hunting = Test-GapsioFeature -Name 'hunting'
    if (-not $hunting) {
        $rows.Add([ordered]@{ key = 'hunting'; title = 'Advanced Hunting access'; workload = 'Platform'; status = 'error'; error = 'Feature Hunting (ThreatHunting.Read.All) is not enabled in this installation.'; result = @() })
        $errors++
    }
    else {
        foreach ($p in $script:GapsioOfficeProbes) {
            try {
                $all = @(Invoke-GapsioOfficeHunting -Query "// GapsioOffice:$($p.key)`n$($p.query)" -Context "office preview $($p.key)")
                $take = if ($p.many) { [int]$p.many } else { 1 }
                $res = @($all | Select-Object -First $take)
                $results[$p.key] = $res
                $rows.Add([ordered]@{ key = $p.key; title = $p.title; workload = $p.workload; status = 'ok'; error = $null; result = $res })
                $ok++
            }
            catch {
                # An optional table that the tenant does not have is "unavailable" – not a failed check
                $missing = $p.optional -and ([string]$_.Exception.Message) -match 'Failed to resolve table expression'
                $rows.Add([ordered]@{ key = $p.key; title = $p.title; workload = $p.workload; status = $(if ($missing) { 'unavailable' } else { 'error' }); error = (Get-GapsioErrorText -Exception $_.Exception -Context "office preview $($p.key) ThreatHunting.Read.All"); result = @() })
                if ($missing) { $unavailable++ } else { $errors++ }
            }
        }
        foreach ($x in @(Get-GapsioOfficeFindings -Results $results)) { $findings.Add($x) }
    }

    # Licence context from the licensing module (how many users hold a Defender for Office 365 plan)
    try {
        $lic = Get-GapsioBlob -Container 'state' -Name 'licensing-latest.json'
        $s = Get-GapsioProp $lic 'summary'
        if ($s) {
            $rows.Add([ordered]@{ key = 'licensing_context'; title = 'Defender for Office 365 licences (licensing module)'; workload = 'Licensing'; status = 'ok'; error = $null
                    result = @([ordered]@{ mdoUsers = [int]$s.mdoUsers; mdoP2Enabled = [int]$s.mdoP2Enabled; mdoP2Consumed = [int]$s.mdoP2Consumed; mdoP1Enabled = [int]$s.mdoP1Enabled; mdoP1Consumed = [int]$s.mdoP1Consumed }) })
        }
    }
    catch { }

    # Anti-phish policy drift: settings history (audit trail) + phish outcomes per policy and day
    $antiphish = $null
    if ($hunting) {
        try {
            $ap = Update-GapsioOfficeAntiPhishHistory
            foreach ($r in @($ap.rows)) { $rows.Add($r); if ($r.status -eq 'ok') { $ok++ } else { $errors++ } }
            foreach ($x in @($ap.findings)) {
                if (-not $x) { continue }
                $findings.Add((New-GapsioFinding -Severity ([string]$x.severity) -Category 'Office' -Title (ConvertTo-GapsioText $x.title) -Detail (ConvertTo-GapsioText $x.detail) -Recommendation (ConvertTo-GapsioText $x.recommendation) -Subject ([string]$x.id) -StableKey))
            }
            $antiphish = $ap.antiphish
        }
        catch {
            $rows.Add([ordered]@{ key = 'antiphish_drift'; title = 'Anti-phish drift'; workload = 'Anti-phish drift'; status = 'error'; error = [string]$_.Exception.Message; result = @() })
            $errors++
        }
    }

    # Changes to the protection policies of all families (audit trail, kept beyond the 30 days of Advanced Hunting)
    $policy = $null
    if ($hunting) {
        try {
            $pc = Update-GapsioOfficePolicyHistory
            $rows.Add($pc.row)
            switch ($pc.row.status) { 'ok' { $ok++ } 'unavailable' { $unavailable++ } default { $errors++ } }
            foreach ($x in @($pc.findings)) {
                if (-not $x) { continue }
                $findings.Add((New-GapsioFinding -Severity ([string]$x.severity) -Category 'Office' -Title (ConvertTo-GapsioText $x.title) -Detail (ConvertTo-GapsioText $x.detail) -Recommendation (ConvertTo-GapsioText $x.recommendation) -Subject ([string]$x.id) -StableKey))
            }
            $policy = $pc.policy
        }
        catch {
            $rows.Add([ordered]@{ key = 'policy_changes'; title = 'Protection policy changes (Exchange admin audit)'; workload = 'Policy changes'; status = 'error'; error = [string]$_.Exception.Message; result = @() })
            $errors++
        }
    }

    # Defender for Office 365 policy baseline (opt-in feature 'exo': Exchange Online admin API, read-only)
    $mailPolicies = @()
    $mailSummary = [ordered]@{ state = 'disabled'; reason = 'Feature OfficePolicies (exo) is not enabled in this installation.' }
    $collections = @('findings')
    if (Test-GapsioFeature -Name 'exo') {
        $prevMail = $null
        try { $prevMail = Get-GapsioBlob -Container 'state' -Name 'officepreview-latest.json' } catch { }
        $prevState = [string](Get-GapsioProp (Get-GapsioProp $prevMail 'mailPolicySummary') 'state')
        try {
            $mp = Update-GapsioOfficeMailPolicies
            $rows.Add($mp.row)
            switch ($mp.row.status) { 'ok' { $ok++ } 'unavailable' { $unavailable++ } default { $errors++ } }
            foreach ($x in @($mp.findings)) {
                if (-not $x) { continue }
                $findings.Add((New-GapsioFinding -Severity ([string]$x.severity) -Category 'MailPolicy' -Title (ConvertTo-GapsioText $x.title) -Detail (ConvertTo-GapsioText $x.detail) -Recommendation (ConvertTo-GapsioText $x.recommendation) -Subject ([string]$x.id) -StableKey))
            }
            $mailSummary = $mp.summary
            $mailPolicies = @($mp.policies)
        }
        catch {
            $reason = "Office policy baseline failed: $($_.Exception.Message)"
            Add-GapsioWarning $reason
            $rows.Add([ordered]@{ key = 'mail_policies'; title = 'Policy baseline (Exchange Online admin API)'; workload = 'Policy baseline'; status = 'unavailable'; error = $reason; result = @() })
            $unavailable++
            $mailSummary = [ordered]@{ state = 'unavailable'; reason = $reason; checkedAt = [DateTime]::UtcNow.ToString('o') }
        }
        if ($mailSummary.state -eq 'unavailable') {
            # Keep the last known policy values visible (marked stale) and keep them out of the drift comparison
            $old = @(Get-GapsioProp $prevMail 'mailPolicies' | Where-Object { $_ })
            if ($old.Count) {
                $mailPolicies = $old
                $mailSummary['stale'] = $true
                $prevSum = Get-GapsioProp $prevMail 'mailPolicySummary'
                $since = Get-GapsioProp $prevSum 'staleSince'; if (-not $since) { $since = Get-GapsioProp $prevSum 'checkedAt' }
                $mailSummary['staleSince'] = $since
                foreach ($k in 'policies', 'settings', 'types', 'learnUrl', 'baselineVersion') { $v = Get-GapsioProp $prevSum $k; if ($null -ne $v) { $mailSummary[$k] = $v } }
            }
        }
        elseif ($prevState -in 'ok', 'partial') { $collections = @('findings', 'mailPolicies') }
    }

    $one = { param($k) if ($results.ContainsKey($k)) { @($results[$k])[0] } else { $null } }
    $num = { param($o, $n) if ($o) { [int](Get-GapsioProp $o $n) } else { $null } }
    $sev = [ordered]@{}
    foreach ($s in 'Critical', 'High', 'Medium', 'Low') { $sev[$s] = @($findings | Where-Object { $_.severity -eq $s }).Count }
    $spoExposed = if ($results.ContainsKey('spo_malware_files')) { @($results['spo_malware_files'] | Where-Object { $_ -and ([int]$_.downloads + [int]$_.shares) -gt 0 }).Count } else { $null }
    $snapshot = [ordered]@{
        module      = 'officepreview'
        version     = (Get-GapsioVersion)
        schema      = 6
        generatedAt = [DateTime]::UtcNow.ToString('o')
        tenantId    = Get-GapsioSetting -Name 'GAPSIO_TENANT_ID'
        windowDays  = 30
        ok          = $ok
        errors      = $errors
        unavailable = $unavailable
        summary     = [ordered]@{
            threatsInInbox            = & $num (& $one 'threat_in_inbox') 'inInbox'
            removedAfterDelivery      = & $num (& $one 'threat_in_inbox') 'deliveredThenRemoved'
            threatsAllowed            = & $num (& $one 'threat_allowed') 'messages'
            clickThroughs             = & $num (& $one 'safelinks_clicks') 'clickedThrough'
            ownDomainSpoofDelivered   = & $num (& $one 'own_domain_spoof') 'dmarcFailDelivered'
            zapActions                = $(if (& $one 'post_delivery') { [int](& $one 'post_delivery').phishZap + [int](& $one 'post_delivery').malwareZap } else { $null })
            teamsThreatsDelivered     = & $num (& $one 'teams_threats') 'stillThere'
            quarantineReleases        = & $num (& $one 'quarantine_actions') 'released'
            quarantineThreatsReleased = $(if (& $one 'quarantine_released') { [int](& $one 'quarantine_released').phish + [int](& $one 'quarantine_released').malware } else { $null })
            policyChanges30d          = $(if ($policy -and $pc.row.status -eq 'ok') { [int]$policy.changes30d } else { $null })
            policyWeakened30d         = $(if ($policy -and $pc.row.status -eq 'ok') { [int]$policy.weakened30d } else { $null })
            spoMalwareDetections      = & $num (& $one 'spo_malware') 'detections'
            spoMalwareExposed         = $spoExposed
            riskyAttachmentsDelivered = & $num (& $one 'email_risky_attachments') 'execOrLure'
            outboundThreats           = & $num (& $one 'outbound_threats') 'messages'
            crossWorkloadChains       = & $num (& $one 'click_then_endpoint') 'chains'
            crossWorkloadDomains      = $(if ($results.ContainsKey('url_cross_workload')) { @($results['url_cross_workload'] | Where-Object { $_ }).Count } else { $null })
            findings                  = $sev
        }
        results     = @($rows)
        findings    = @($findings)
        antiphish   = $antiphish
        policyChanges = $policy
        mailPolicies  = @($mailPolicies)
        mailPolicySummary = $mailSummary
        warnings    = @(Get-GapsioWarnings)
    }
    $r = Save-GapsioSnapshot -Module 'officepreview' -Snapshot $snapshot -Collections $collections -Started $started
    Write-Information "Gapsio office preview: done, $ok probe(s) ok, $errors failed, $unavailable unavailable, $($r.changes) change(s)." -InformationAction Continue
    $r
}
