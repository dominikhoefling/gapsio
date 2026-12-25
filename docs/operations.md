---
title: Operations, Schedules, Teams Webhooks & Configuration Settings
description: Configure collection schedules, Microsoft Teams and Power Automate notifications, snapshot retention, custom control mapping, and Function App environment variables in Gapsio.
---

# Operations and settings

## Runs

- Scheduled daily (times below, UTC) and on demand via **Collect now** in the portal. The preview modules run every
  six hours (`officepreview` at :15, `purviewpreview` at :45; fixed schedules), the change digest daily at 04:05, the tenant baseline daily at 04:35.
- After the endpoint run (scheduled or on demand) Gapsio checks once a day for a new release and refreshes the
  assistant's knowledge index when the assistant is enabled.
- Logs: Application Insights in the Gapsio resource group.
- Cost: Flex Consumption with daily runs, a small storage account and Log Analytics with little data – usually a few
  euros per month; larger tenants accordingly more.

## App settings

Set by the install script; change them in the Function App configuration or via the install script parameters.

| Setting | Default | Meaning |
|---|---|---|
| `GAPSIO_MODULES` | `endpoint,agents` | Enabled modules (`endpoint`, `agents`, `access`, `licensing`, `officepreview`, `purviewpreview`, `digest`, `tenant`) – derived from `-Features` |
| `GAPSIO_FEATURES` | `hunting,indicators` | Endpoint data sources (`hunting`, `indicators`, `coverage`, `response`, `detections`, `inventory`, `audit`) and `exo` (Office policy baseline via the Exchange Online admin API, feature OfficePolicies) – derived from `-Features` |
| `GAPSIO_EXO_BASE_URL` | `https://outlook.office365.com` | Exchange Online admin API host for the Office policy baseline; sovereign clouds: `https://outlook.office365.us` (GCC High), `https://outlook-dod.office365.us` (DoD), `https://outlook.office365.cn` (21Vianet). Other hosts are rejected |
| `GAPSIO_SCHEDULE_ENDPOINT` | `0 17 2 * * *` | Schedule of the endpoint collection (NCRONTAB, UTC) |
| `GAPSIO_SCHEDULE_AGENTS` | `0 32 2 * * *` | Schedule of the agents collection |
| `GAPSIO_SCHEDULE_ACCESS` | `0 47 2 * * *` | Schedule of the access collection |
| `GAPSIO_SCHEDULE_LICENSING` | `0 17 3 * * *` | Schedule of the licensing collection |
| `GAPSIO_SCHEDULE_TENANT` | `0 35 4 * * *` | Schedule of the [tenant baseline](modules/tenant.md) collection |
| `GAPSIO_LICENSING_DAYS` | `30` | Observation window for device logons (7–90, [Licensing module](modules/licensing.md)) |
| `GAPSIO_LICENSING_DEVICES_PER_USER` | `5` | Devices covered per user licence |
| `GAPSIO_LICENSING_DETAIL` | `users` | `users` keeps UPNs in the licensing snapshot, `aggregate` pseudonymises them |
| `GAPSIO_LICENSING_SHARED_MIN_USERS` | `4` | A client used by at least this many people in the window counts as shared (minimum 2) |
| `GAPSIO_LICENSING_SERVICE_PATTERN` | built-in list (svc, srv, service, admin, kiosk, scan …) | Regular expression for account names that are service or admin accounts and do not count as users; an invalid expression is ignored with a notice |
| `GAPSIO_CHANGE_RETENTION_DAYS` | `365` | Retention of the change history (`-ChangeRetentionDays`) |
| `GAPSIO_SNAPSHOT_RETENTION_DAYS` | `365` | Retention of the snapshots (`-SnapshotRetentionDays`); informational – the storage lifecycle rule enforces it |
| `GAPSIO_DEVICE_INVENTORY` | `false` | Device inventory via Intune Remediations (`-DeviceInventory`) |
| `GAPSIO_DEVICE_LOOKBACK_DAYS` | `7` | How far back device state is read from Advanced Hunting |
| `GAPSIO_DATA_APP_ID` | – | Pre-created data-access app (workload identity federation) |
| `GAPSIO_TENANTS`, `GAPSIO_TENANT_NAME`, `GAPSIO_FLEET_STALE_HOURS` | –, –, `48` | Customer tenants, home tenant name and stale threshold of the [MSP fleet](msp.md) (`Add-GapsioTenant.ps1`) |
| `GAPSIO_UPDATE_CHECK` | `true` | Daily check for new releases (no tenant data sent) |
| `GAPSIO_NOTIFY_WEBHOOK` | – | Webhook for notifications about new findings (`-NotifyWebhookUrl`) |
| `GAPSIO_NOTIFY_MIN_SEVERITY` | `High` | Minimum severity of new findings that are sent (`-NotifyMinSeverity`) |
| `GAPSIO_REPORT_WEBHOOK` | – | Webhook for the [weekly report](reports.md) (https, or `notify` = the notification webhook); empty = off (`-ReportWebhookUrl`) |
| `GAPSIO_REPORT_SCHEDULE` | `0 30 6 * * 1` | Schedule of the weekly report (Monday 06:30 UTC) |
| `GAPSIO_REPORT_LANG` | `en` | Language of the weekly report (`en`, `de`; `-ReportLanguage`) |
| `GAPSIO_UPDATE_REPOSITORY` | – | Different GitHub repository for the update check (e.g. an internal mirror) |
| `GAPSIO_MAX_GROUP_MEMBERS` | `10000` | Cap when resolving group members (Access module) |
| `GAPSIO_PAGE_SIZE` | `2000` | Devices per stored page (`state/endpoint-devices/NNNN.json`) |
| `GAPSIO_CVE_LIMIT` | `200` | Exploitable vulnerabilities: CVEs listed per run, highest risk first (1–1000; [endpoint](modules/endpoint.md#exploitable-vulnerabilities)) |
| `GAPSIO_CVE_AGE_DAYS` | `30` | Exploitable vulnerabilities: age after which an exploitable CVE without weakened or internet-facing devices becomes a Medium finding |
| `GAPSIO_CVE_FINDINGS` | `25` | Exploitable vulnerabilities: CVEs with an individual finding; the rest is aggregated per severity |
| `GAPSIO_FINDING_ROLLUP` | `200` | Above this many devices, identical per-device findings are rolled up into one finding with the device count |
| `GAPSIO_DIGEST_SERVICES` | – | Regular expression for more services in the [change digest](modules/digest.md), e.g. `Microsoft Teams\|SharePoint` |
| `GAPSIO_ASSISTANT` | `false` | Portal assistant on/off (`-Assistant`, [installation](installation.md#optional-portal-assistant)) |
| `GAPSIO_AI_ENDPOINT` | – | Azure OpenAI endpoint (`https://<name>.openai.azure.com/`, `-AssistantEndpoint`) |
| `GAPSIO_AI_DEPLOYMENT` | `gpt-4.1-mini` | Chat deployment (`-AssistantDeployment`) |
| `GAPSIO_AI_EMBEDDING_DEPLOYMENT` | `text-embedding-3-small` | Embedding deployment for the documentation search; empty = keyword search (`-AssistantEmbeddingDeployment`) |
| `GAPSIO_AI_API_VERSION` | `2024-10-21` | Azure OpenAI API version |
| `GAPSIO_AI_TOOL_ROUNDS` | `4` | Maximum tool rounds per question (0–6) |
| `GAPSIO_LOGIN_HOST`, `GAPSIO_MDE_API` | `login.microsoftonline.com`, `https://api.securitycenter.microsoft.com/api/indicators` | Sign-in host for the data-access app and Defender for Endpoint API base – only for other clouds |
| `GAPSIO_TENANT_ID`, `GAPSIO_CLIENT_ID`, `GAPSIO_STORAGE_ACCOUNT`, `GAPSIO_STORAGE_SUFFIX` | set by the template | Do not change |

## Notifications

After each run Gapsio can post **new findings** (not in the previous run, at least `GAPSIO_NOTIFY_MIN_SEVERITY`, not
accepted) to a webhook:

- **Teams**: create a workflow in the channel with the template *"Post to a channel when a webhook request is received"* and pass its URL.
  Gapsio sends an Adaptive Card with the findings and a link to the portal.
- **E-mail or anything else**: a Power Automate flow with the trigger *"When an HTTP request is received"* – the payload
  also contains the plain field `gapsio.findings` (severity, category, title, device, and `assignee` with `type`,
  `displayName` and `mail` when the finding is [assigned](portal.md#exceptions-and-assignments) to someone). A flow can
  use `assignee.mail` to notify the person, group or distribution list directly.

```powershell
./setup/Install-Gapsio.ps1 -ResourceGroup rg-gapsio -NotifyWebhookUrl "https://…" -NotifyMinSeverity High
```

Re-runs keep the webhook unless you pass a new one. Gapsio only sends findings – no exclusion values or command lines.

For a weekly management summary of all modules (open findings and trend, stale modules, expiring risk acceptances) to
the same or another webhook, see [Weekly report](reports.md).

## Notices after a run

Missing data does not abort a run; it shows up as a notice in the portal.

| Notice | Meaning | What to do |
|---|---|---|
| `HTTP 403 … Not in the token: X` | Permission `X` is not granted, or was granted after the managed identity's current token was issued | Re-run the install or `Grant-GapsioPermissions.ps1` (lists what is granted). Azure caches managed identity tokens for up to 24 hours – the notice disappears with the next token. |
| `HTTP 403 … The token contains X` | The permission is there, but the API refuses anyway | Usually a missing licence (Agent ID, Agent 365) or a preview API that is not enabled in the tenant |
| `HTTP 400/404` on agent APIs | The API is not available in the tenant (yet) | Nothing – the agents module shows what it can |
| Assistant: `Azure OpenAI rate limit: the deployment … has too few tokens per minute` | The chat deployment's capacity is smaller than one question needs (installations before 0.8.2 were created with 10,000 tokens per minute) | Raise the capacity – it is a rate limit, billing stays per token: `az cognitiveservices account deployment create -g <resource group> -n <oai-… resource> --deployment-name gpt-4.1-mini --model-name gpt-4.1-mini --model-version <current version> --model-format OpenAI --sku-name GlobalStandard --sku-capacity 50` |

## Storage layout

| Container | Content |
|---|---|
| `state` | Current state per module, change history, run log, update info, exceptions, assignments and their audit log, licence key entered in the portal, local exclusion history (`endpoint-localstate.json`), Office policy histories (`office-*-history.json`, 400 days) and the assistant's knowledge index (`assistant-index.json`, documentation only) |
| `state/endpoint-devices/`, `state/endpoint-coverage/`, `state/endpoint-vulnerabilities/` | Device, coverage and vulnerability lists in pages of `GAPSIO_PAGE_SIZE` entries, with a tab-separated search index (`endpoint-devices.tsv`) and a fingerprint list for drift detection |
| `snapshots` | Dated snapshots of every run (optionally immutable) |
| `config` | Your custom baseline (`mdav-baseline.json`) and control mapping (`control-mapping.json`) |

## Large fleets

Gapsio is built for tenants with a few hundred up to several hundred thousand devices:

- **Advanced Hunting** returns at most 100,000 rows per query. When a query hits that limit Gapsio counts the
  result and re-runs it in hash shards over `DeviceId`, so every device is collected exactly once. The run also
  keeps within the 45-calls-per-minute budget of the API. If a shard is still truncated the run shows a notice.
- **Device lists** are not stored inside the snapshot but in pages; the snapshot keeps the aggregates
  (`deviceStats`) the charts need. The portal loads the full list up to 10,000 devices; above that the Devices
  view searches and filters on the server (`api/devices`) and opens single devices via `api/device`.
- **Findings** that affect more than `GAPSIO_FINDING_ROLLUP` devices (e.g. Tamper Protection off on 12,000 devices)
  are rolled up into one finding with the device count and a sample of names; the exact set is one filter click
  away in the Devices view.
- **Function memory**: the template deploys 4 GB instances (`instanceMemoryMB`). A run with 300,000 devices takes
  roughly 15–30 minutes, most of it waiting for Advanced Hunting; 2 GB is enough below ~50,000 devices.
- `tests/Invoke-GapsioScaleTest.ps1 -Devices 300000` runs the paging, search and drift code against a synthetic
  fleet locally and prints timings.
