# Scheduled run of the 'signins' report. Schedule (UTC, NCRONTAB): app setting SCHEDULE_SIGNINS.
param($Timer)
Import-Module ReportPlatform
Invoke-ScheduledReport -Id 'signins'
