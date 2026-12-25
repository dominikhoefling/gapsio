param($Timer)
Import-Module Gapsio
# Weekly management summary to a webhook. Off unless GAPSIO_REPORT_WEBHOOK is set; sent at most once within 20 hours.
$r = Send-GapsioReport -Trigger 'schedule'
Write-Information "Weekly report: $($r.result)" -InformationAction Continue
