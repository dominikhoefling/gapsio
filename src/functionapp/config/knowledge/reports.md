---
title: Weekly Security Posture Report to Teams & Power Automate E-mail
description: Send a scheduled Gapsio management summary of Defender, Entra Agent ID and Office findings to a Microsoft Teams workflow or a Power Automate flow that e-mails it.
---

# Weekly report

Gapsio can send a short **management summary** of all enabled modules once a week (default: Monday 06:30 UTC) to a
webhook – a Teams workflow that posts it to a channel, or a Power Automate flow that e-mails it. The report is built
from the data Gapsio already keeps in your storage account; it makes no extra calls to Microsoft APIs.

The report is **off** until you set a webhook.

## What the report contains

| Section | Content |
|---|---|
| Needs attention | Modules that have not run for more than 48 hours, expired and expiring risk acceptances, open High/Critical findings without an assignee, licence and update notices |
| Open findings | Open (not accepted) findings by severity now, and the change against the last run at least 7 days ago |
| Facts | New and resolved findings in the last 7 days, High/Critical findings without an assignee, notices of the last runs, version |
| Modules | Per module: open findings (Critical/High/Medium/Low), change, new/resolved, last run (a module without a run for more than 48 hours is highlighted – usually a stopped Function App, a missing permission or a failed deployment) |
| Top findings | Up to five open High/Critical findings that are not accepted, with module and assignee |
| Risk acceptances | Acceptances that expire within 14 days and acceptances that have expired (their findings count as open again) |
| Link | **Open executive report** opens the [executive report](portal.md) in the portal |

**Community edition:** without a licence the report contains counts only – no finding titles and no acceptance titles.
The report says so in one line.

The report never contains the webhook URL, tokens, exclusion values or command lines.

## Set it up

### Teams channel

1. In the Teams channel open **Workflows** and choose *"Post to a channel when a webhook request is received"*.
2. Copy the URL of the workflow.
3. Set the app setting (or pass it to the install script):

```powershell
./setup/Install-Gapsio.ps1 -ResourceGroup rg-gapsio -ReportWebhookUrl "https://…" -ReportLanguage en
```

If you already use [notifications](operations.md#notifications) for new findings, `-ReportWebhookUrl notify` sends the
report to the same webhook.

### E-mail via Power Automate

1. Create a flow with the trigger *"When an HTTP request is received"* (or *"When a Teams webhook request is received"*).
2. Add the action **Send an email (V2)**. The trigger body contains the plain object `gapsioReport`, for example:
   - Subject: `@{triggerBody()?['gapsioReport']?['title']} – @{triggerBody()?['gapsioReport']?['period']?['text']}`
   - Body: the `attention` list, `totals.open` and the `modules` table, plus the link `gapsioReport.portal`.
3. Copy the URL of the trigger into `GAPSIO_REPORT_WEBHOOK`.

The same payload also contains the Adaptive Card, so one flow can post to Teams *and* send an e-mail.

### Test it

Open **Settings → Weekly report** in the portal. It shows whether the report is on, the schedule, the language, the
last report (when, result, scheduled or test) and a **preview** built from the current data. **Send test report now**
sends the report immediately (administrators only, at most once every two minutes).

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `GAPSIO_REPORT_WEBHOOK` | – | Webhook URL (https only) or `notify` to reuse `GAPSIO_NOTIFY_WEBHOOK`. Empty = off (`-ReportWebhookUrl`) |
| `GAPSIO_REPORT_SCHEDULE` | `0 30 6 * * 1` | Schedule (NCRONTAB, UTC) – Monday 06:30 |
| `GAPSIO_REPORT_LANG` | `en` | Language of the report: `en` or `de` (`-ReportLanguage`) |

Re-runs of the install script keep these settings unless you pass new values. `Update-Gapsio.ps1` adds
`GAPSIO_REPORT_SCHEDULE` to older installations so the timer function can start.

## Behaviour

- **Once a week, not twice:** a scheduled report is sent at most once within 20 hours, even if the timer fires twice
  (restart, scale-out). A test report from the portal is always sent and does not count as the scheduled one.
- **Failures:** if the webhook fails, the error (without the URL) is stored and shown in the portal; nothing is retried
  until the next scheduled run. An `http://` URL is refused with a notice.
- **Size:** the card is kept below the Teams limit (about 28 KB): lists are shortened and long titles are cut.
- **Stored result:** `state/report-last.json` holds the last report that was sent, when, how (schedule or test, by
  whom) and the result.

## Sample payload

```json
{
  "type": "message",
  "attachments": [ { "contentType": "application/vnd.microsoft.card.adaptive", "content": { "type": "AdaptiveCard", "version": "1.4", "body": ["…"], "actions": [ { "type": "Action.OpenUrl", "title": "Open executive report", "url": "https://<function app>/#/report" } ] } } ],
  "gapsioReport": {
    "schema": 1, "kind": "weeklyReport", "title": "Gapsio weekly report", "lang": "en",
    "generatedAt": "2025-06-16T06:30:00Z",
    "period": { "from": "2025-06-09T06:30:00Z", "to": "2025-06-16T06:30:00Z", "days": 7, "text": "2025-06-09 to 2025-06-16" },
    "tier": "Full", "countsOnly": false, "portal": "https://<function app>/#/report",
    "totals": {
      "open": { "Critical": 1, "High": 4, "Medium": 2, "Low": 1 },
      "previous": { "Critical": 0, "High": 2, "Medium": 2, "Low": 1 },
      "delta": { "Critical": 1, "High": 2, "Medium": 0, "Low": 0 },
      "new": 1, "resolved": 1, "unassignedHigh": 1, "openHigh": 2, "warnings": 2
    },
    "modules": [
      { "module": "endpoint", "name": "Endpoint", "lastRun": "2025-06-16T03:30:00Z", "hoursSinceRun": 3, "stale": false,
        "open": { "Critical": 1, "High": 3, "Medium": 2, "Low": 1 }, "delta": { "Critical": 1, "High": 1, "Medium": 0, "Low": 0 },
        "new": 1, "resolved": 1, "warnings": 2 },
      { "module": "agents", "name": "AI agents", "lastRun": "2025-06-13T18:30:00Z", "hoursSinceRun": 60, "stale": true,
        "open": { "Critical": 0, "High": 1, "Medium": 0, "Low": 0 }, "delta": null, "new": 0, "resolved": 0, "warnings": 0 }
    ],
    "stale": [ "AI agents" ], "staleHours": 48,
    "top": [ { "severity": "Critical", "title": "Tamper protection off", "module": "endpoint", "moduleName": "Endpoint", "assignee": "Bob" } ],
    "acceptances": { "expiringDays": 14, "expiringCount": 1, "expiredCount": 0,
      "expiring": [ { "title": "Legacy app exclusion", "module": "endpoint", "owner": "Workplace team", "expires": "2025-06-21", "daysLeft": 5 } ], "expired": [] },
    "license": { "status": "Valid", "plan": "Annual", "expires": "2026-03-31", "daysLeft": 288, "tier": "Full", "attention": false, "text": "valid until 2026-03-31" },
    "update": { "current": "0.16.0", "latest": "0.17.0", "available": true, "url": "https://github.com/…/releases/tag/v0.17.0" },
    "attention": [ "Not run for more than 48 hours: AI agents. Check the Function App and Application Insights.", "…" ],
    "notes": []
  }
}
```

In the Community edition `top`, `acceptances.expiring` and `acceptances.expired` are empty (the counts stay),
`countsOnly` is `true` and `notes` contains the hint.
