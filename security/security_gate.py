#!/usr/bin/env python3
"""
Security Gate - règles de décision automatiques.

Lit les rapports JSON des scanners (Semgrep, Gitleaks, Trivy, OWASP ZAP),
classe les vulnérabilités par criticité, applique la politique
security/policy.json et BLOQUE la pipeline (code de sortie 1) si un seuil
est dépassé. Génère un rapport Markdown et peut pousser les métriques
vers Prometheus Pushgateway (dashboard sécurité Grafana).
"""
import argparse
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"]


def load_json(path):
    if not path.exists() or path.stat().st_size == 0:
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def parse_semgrep(data):
    mapping = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    findings = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        message = (extra.get("message") or "").strip().splitlines()
        findings.append({
            "severity": mapping.get(extra.get("severity"), "low"),
            "rule": r.get("check_id"),
            "location": f"{r.get('path')}:{r.get('start', {}).get('line')}",
            "message": message[0][:200] if message else "",
        })
    return findings


def parse_gitleaks(data):
    return [{
        "severity": "critical",
        "rule": leak.get("RuleID"),
        "location": f"{leak.get('File')}:{leak.get('StartLine')}",
        "message": f"Secret détecté : {leak.get('Description', '')}",
    } for leak in (data or [])]


def parse_trivy(data):
    findings = []
    for result in data.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            findings.append({
                "severity": (v.get("Severity") or "unknown").lower(),
                "rule": v.get("VulnerabilityID"),
                "location": f"{v.get('PkgName')} {v.get('InstalledVersion')} "
                            f"(corrigé en : {v.get('FixedVersion') or '-'})",
                "message": (v.get("Title") or "")[:200],
            })
    return findings


def parse_zap(data):
    mapping = {"3": "high", "2": "medium", "1": "low", "0": "info"}
    findings = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            findings.append({
                "severity": mapping.get(str(alert.get("riskcode")), "info"),
                "rule": f"ZAP-{alert.get('pluginid')}",
                "location": f"{alert.get('count', '?')} occurrence(s)",
                "message": alert.get("name") or alert.get("alert", ""),
            })
    return findings


# catégorie -> (fichier de rapport, parseur, libellé)
SCANNERS = {
    "sast": ("semgrep.json", parse_semgrep, "SAST (Semgrep)"),
    "secrets": ("gitleaks.json", parse_gitleaks, "Secrets (Gitleaks)"),
    "sca": ("trivy-fs.json", parse_trivy, "SCA dépendances (Trivy)"),
    "image": ("trivy-image.json", parse_trivy, "Image Docker (Trivy)"),
    "dast": ("zap.json", parse_zap, "DAST (OWASP ZAP)"),
}


def push_metrics(url, results, blocked):
    lines = ["# TYPE security_findings gauge"]
    for category, counts in results.items():
        for severity, n in counts.items():
            lines.append(f'security_findings{{category="{category}",severity="{severity}"}} {n}')
    lines += [
        "# TYPE security_gate_status gauge",
        f"security_gate_status {0 if blocked else 1}",
        "# TYPE security_gate_last_run_timestamp_seconds gauge",
        f"security_gate_last_run_timestamp_seconds {int(time.time())}",
    ]
    request = urllib.request.Request(
        f"{url.rstrip('/')}/metrics/job/security_gate",
        data=("\n".join(lines) + "\n").encode(), method="PUT")
    try:
        urllib.request.urlopen(request, timeout=5)
        print(f"Métriques envoyées à {url}")
    except OSError as exc:
        print(f"Pushgateway injoignable ({exc})")


def main():
    parser = argparse.ArgumentParser(description="Security Gate DevSecOps")
    parser.add_argument("--reports", default="reports", help="dossier des rapports JSON")
    parser.add_argument("--policy", default="security/policy.json")
    parser.add_argument("--require", default="",
                        help="catégories obligatoires (ex: sast,secrets,sca,image)")
    parser.add_argument("--pushgateway", default=os.environ.get("PUSHGATEWAY_URL", ""))
    args = parser.parse_args()

    reports = Path(args.reports)
    reports.mkdir(exist_ok=True)
    with open(args.policy, encoding="utf-8") as f:
        policy = json.load(f)
    required = [c for c in args.require.split(",") if c]

    blocked = False
    results = {}
    table = ["# Rapport Security Gate", "",
             "| Contrôle | Critical | High | Medium | Low | Décision |",
             "|---|---|---|---|---|---|"]
    details = []

    for category, (filename, parse, label) in SCANNERS.items():
        data = load_json(reports / filename)
        if data is None:
            if category in required:
                blocked = True
                table.append(f"| {label} | - | - | - | - | ❌ BLOQUÉ (rapport manquant) |")
            continue
        findings = parse(data)
        counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES}
        results[category] = counts
        rule = policy.get(category, {})
        to_block = [f for f in findings if f["severity"] in rule.get("block", [])]
        to_warn = [f for f in findings if f["severity"] in rule.get("warn", [])]
        if to_block:
            decision, blocked = "❌ BLOQUÉ", True
        elif to_warn:
            decision = "⚠️ AVERTISSEMENT"
        else:
            decision = "✅ OK"
        table.append(f"| {label} | {counts['critical']} | {counts['high']} | "
                     f"{counts['medium']} | {counts['low']} | {decision} |")
        if to_block or to_warn:
            details.append(f"\n## {label}\n")
            ordered = sorted(to_block + to_warn, key=lambda f: SEVERITIES.index(f["severity"]))
            for f in ordered[:20]:
                details.append(f"- **{f['severity'].upper()}** `{f['rule']}` : "
                               f"{f['location']} : {f['message']}")

    verdict = ("❌ **PIPELINE BLOQUÉE** : au moins une vulnérabilité dépasse le seuil de la politique."
               if blocked else "✅ **PIPELINE AUTORISÉE** : aucune vulnérabilité bloquante.")
    report = "\n".join(table + ["", verdict] + details) + "\n"
    print(report)

    (reports / "security-report.md").write_text(report, encoding="utf-8")
    (reports / "security-summary.json").write_text(
        json.dumps({"blocked": blocked, "results": results}, indent=2), encoding="utf-8")
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as f:
            f.write(report)
    if args.pushgateway:
        push_metrics(args.pushgateway, results, blocked)

    sys.exit(1 if blocked else 0)


if __name__ == "__main__":
    main()