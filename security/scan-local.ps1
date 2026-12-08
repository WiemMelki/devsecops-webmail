# Scan de securite local : memes outils que la pipeline CI.
# Les resultats sont envoyes au Pushgateway -> dashboard Securite Grafana + alertes.
New-Item -ItemType Directory -Force reports | Out-Null

Write-Host "1/4 SAST (Semgrep)..." -ForegroundColor Cyan
docker run --rm -v "${PWD}:/src" -w /src semgrep/semgrep semgrep scan --config p/python --config p/flask --config security/semgrep-rules.yml --metrics=off --json-output=reports/semgrep.json app/

Write-Host "2/4 Secrets (Gitleaks)..." -ForegroundColor Cyan
docker run --rm -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=* -v "${PWD}:/repo" zricethezav/gitleaks:v8.21.2 git /repo --redact --exit-code 0 --report-format json --report-path /repo/reports/gitleaks.json

Write-Host "3/4 SCA dependances (Trivy)..." -ForegroundColor Cyan
docker run --rm -v "${PWD}:/work" -v trivy-cache:/root/.cache aquasec/trivy:0.58.1 fs --scanners vuln --quiet --timeout 30m --skip-db-update --format json --output /work/reports/trivy-fs.json /work/app

Write-Host "4/4 Image Docker (Trivy)..." -ForegroundColor Cyan
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "${PWD}:/work" -v trivy-cache:/root/.cache aquasec/trivy:0.58.1 image --ignore-unfixed --scanners vuln --quiet --timeout 30m --skip-db-update --format json --output /work/reports/trivy-image.json webmail:local

Write-Host "Security Gate..." -ForegroundColor Cyan
python security/security_gate.py --reports reports --require sast,secrets,sca,image --pushgateway http://localhost:9091