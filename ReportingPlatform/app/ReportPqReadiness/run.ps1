# Scheduled run of the 'pq-readiness' report. Schedule (UTC, NCRONTAB): app setting SCHEDULE_PQ_READINESS.
param($Timer)
Import-Module ReportPlatform
Invoke-ScheduledReport -Id 'pq-readiness'
