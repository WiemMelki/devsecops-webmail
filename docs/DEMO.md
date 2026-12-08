# Scénario de démonstration (environ 15 minutes)

Avant la démo : `docker compose up -d`, puis ouvrir les onglets Webmail, Grafana (les 2 dashboards), Prometheus `/alerts`, Mailpit et GitHub Actions.

## Partie 1 — Sécurité : une faille est bloquée automatiquement (scénarios 1 à 6)

1. Montrer la recherche sécurisée dans `app/app.py` (requête paramétrée).
2. **Injecter la faille** : `python demo/inject_vuln.py`. Montrer le diff : la requête est maintenant construite avec une f-string (injection SQL).
3. **Commit et push** sur une branche de démo :
   `git checkout -b demo-faille-sql`, puis `git commit -am "Demo : recherche avec requete dynamique"`, puis `git push -u origin demo-faille-sql`
4. Sur GitHub Actions : la pipeline **démarre automatiquement**.
5. Job **2. SAST** : Semgrep détecte `webmail-sql-injection` (CWE-89) et `tainted-sql-string`, classées HIGH.
6. Job **6. Security Gate** : tableau **❌ BLOQUÉ** dans le Summary, et le job échoue. Les jobs 7 et 8 ne s'exécutent pas : **la version vulnérable n'est jamais déployée**. Le job 9 envoie la notification.
7. En local, `powershell -ExecutionPolicy Bypass -File security\scan-local.ps1` : le dashboard Sécurité passe à **BLOQUÉ**, l'alerte `SecurityGateBloquee` se déclenche et l'**email arrive dans Mailpit**.

## Partie 2 — Correction et déploiement (scénarios 7 et 8)

8. Restaurer le code sécurisé : `python demo/inject_vuln.py --revert`, puis `git commit -am "Fix : requete parametree"`, puis `git push`.
9. La pipeline repasse au vert : Security Gate **✅ AUTORISÉE**, puis **déploiement en environnement de test et scan DAST OWASP ZAP** (job 7). Télécharger l'artefact `dast-report` et ouvrir `zap-report.html`.
10. Relancer `scan-local.ps1` : le dashboard revient à **AUTORISÉ** et l'email `RESOLVED` arrive.

## Partie 3 — Performance et expérience utilisateur (scénarios 9 et 10)

11. Ouvrir le dashboard **Performance** (rafraîchissement toutes les 5 s).
12. Lancer la charge : `docker compose --profile load run --rm k6`
13. Commenter en direct : utilisateurs virtuels (0 à 50), requêtes/s, **latence p95**, **CPU et RAM**, score **Apdex**.
14. Montrer le résumé k6 : seuils p95 < 500 ms et erreurs < 1 % respectés.

## Partie 4 — Incidents et alertes

15. **Brute force** : 6 mauvais mots de passe sur le Webmail, puis alerte `BruteForceSuspecte` et email ; logs `login_failed` visibles dans le dashboard Sécurité.
16. **Panne** : `docker compose stop webmail`. Après 30 s, alerte `WebmailDown` et email. Puis `docker compose start webmail` : email `RESOLVED`.
17. **Traces** : dans Jaeger (http://localhost:16686), service `webmail`, ouvrir une trace ; retrouver le même `trace_id` dans les logs Loki.