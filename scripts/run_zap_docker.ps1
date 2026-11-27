# Official OWASP ZAP Baseline DAST Scan via Docker
# Prerequisite: Ensure Docker Desktop is running, and Django is running on port 8000:
#   .\.venv\Scripts\python.exe manage.py runserver 0.0.0.0:8000

$ReportDir = Join-Path $PSScriptRoot "..\docs\reports"
New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null

Write-Host "Running OWASP ZAP Baseline Scan against http://host.docker.internal:8000 ..." -ForegroundColor Cyan
docker run --rm -v "${ReportDir}:/zap/wrk/:rw" -t zaproxy/zap-stable zap-baseline.py `
  -t http://host.docker.internal:8000 `
  -r zap_baseline_report.html `
  -I

Write-Host "OWASP ZAP report saved to docs\reports\zap_baseline_report.html" -ForegroundColor Green
