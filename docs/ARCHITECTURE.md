# Architecture technique et justification des choix

## 1. Vue d'ensemble

```mermaid
flowchart LR
    dev([Développeur]) -->|commit / PR / main| gh[(GitHub)]

    subgraph CI["Bloc 1 — Chaîne CI/CD DevSecOps (GitHub Actions)"]
        direction TB
        t[1. Tests pytest]
        s[2. SAST Semgrep]
        g[3. Secrets Gitleaks]
        c[4. SCA Trivy]
        b[5. Build + scan image Trivy]
        gate{6. Security Gate<br/>policy.json}
        dast[7. Déploiement test<br/>+ DAST OWASP ZAP]
        pub[8. Publication image GHCR]
        n[9. Notification]
        t & s & g & c & b --> gate
        gate -->|autorisé| dast --> pub --> n
        gate -->|bloqué| n
    end
    gh --> CI

    subgraph RUN["Bloc 2 — Webmail en environnement de test (Docker Compose)"]
        w[Webmail Flask<br/>Gunicorn]
    end
    pub -.image validée.-> RUN

    subgraph OBS["Bloc 3 — Analyse, visualisation, alerting"]
        p[(Prometheus)]
        l[(Loki)]
        j[(Jaeger)]
        pg[Pushgateway]
        am[Alertmanager]
        mp[Mailpit<br/>emails]
        gr[Grafana<br/>2 dashboards]
    end

    w -->|/metrics| p
    w -->|logs JSON| pt[Promtail] --> l
    w -->|traces OTLP| j
    ne[node-exporter] --> p
    ca[cAdvisor] --> p
    scan[scan-local.ps1<br/>Security Gate] --> pg --> p
    k6[k6 charge] -->|remote write| p
    p --> am --> mp
    p & l & j --> gr
```

Les deux modules sont **intégrés** : la Security Gate produit des métriques (`security_findings`, `security_gate_status`) collectées par le même Prometheus que les métriques applicatives. Elles s'affichent dans Grafana et déclenchent les mêmes alertes (`SecurityGateBloquee`, `VulnerabilitesCritiques`) que les incidents de production.

## 2. Bloc 1 — Chaîne CI/CD DevSecOps

Déclenchement automatique : `push` sur toutes les branches, `pull_request` vers `main`, et lancement manuel.

| Job | Outil | Rôle | Rapport |
|---|---|---|---|
| 1 | pytest | 10 tests fonctionnels et de sécurité (CSRF, IDOR, en-têtes, authentification) | logs |
| 2 | Semgrep | SAST : règles officielles `p/python`, `p/flask` + règles maison (injection SQL, injection de commande, debug Flask) | `semgrep.json` |
| 3 | Gitleaks | Détection de secrets dans **tout l'historique Git** | `gitleaks.json` |
| 4 | Trivy fs | SCA : vulnérabilités connues (CVE) des dépendances Python | `trivy-fs.json` |
| 5 | Docker + Trivy image | Build de l'image et scan des paquets système | `trivy-image.json` |
| 6 | Security Gate | Agrège les rapports, classe par criticité, applique la politique et **bloque** si besoin | `security-report.md` |
| 7 | Docker Compose + OWASP ZAP | Déploiement en environnement de test puis DAST (baseline) | `zap-report.html` |
| 8 | GHCR | Publication de l'image **validée** (uniquement sur `main`) | image taguée `latest` + SHA |
| 9 | Discord / email GitHub | Notification du résultat | – |

### Politique de blocage (`security/policy.json`)

| Contrôle | Bloque si | Avertit si | Justification |
|---|---|---|---|
| SAST | Critical, High | Medium | Une faille dans notre code est corrigeable immédiatement |
| Secrets | Tout secret | – | Un secret publié est compromis : tolérance zéro |
| SCA | Critical, High | Medium | Une mise à jour de version suffit en général |
| Image Docker | Critical | High | Les failles de l'image de base ne dépendent pas de nous ; `--ignore-unfixed` ne garde que les failles corrigeables |
| DAST | Critical, High | Medium | Faille exploitable sur l'application en fonctionnement |

Un rapport manquant (scanner en échec) est considéré comme **bloquant** : on ne valide jamais une version qui n'a pas été analysée (principe *fail-safe*).

## 3. Bloc 2 — Application cible instrumentée

Webmail Flask : connexion, boîte de réception, envoi, lecture, recherche.

| Mesure de sécurité | Implémentation |
|---|---|
| Injection SQL | Requêtes paramétrées (`?`) |
| CSRF | Jeton par session vérifié sur chaque POST |
| IDOR | Un utilisateur ne lit que ses propres messages (sinon 404) |
| XSS / clickjacking | Échappement Jinja2, CSP stricte, `X-Frame-Options: DENY`, `nosniff` |
| Mots de passe | Hachage Werkzeug (scrypt) |
| Conteneur | Utilisateur non-root, image slim, healthcheck, serveur Gunicorn |

| Signal | Implémentation | Destination |
|---|---|---|
| Métriques | `prometheus_client` : requêtes, latence (histogramme), connexions réussies/échouées, emails envoyés, CPU/RAM du processus | Prometheus |
| Logs | JSON structurés (`event`, `user`, `ip`, `status`, `duration_ms`, `trace_id`) | Promtail -> Loki |
| Traces | OpenTelemetry (instrumentation Flask, export OTLP) | Jaeger |

Le champ `trace_id` dans chaque log relie les **trois piliers de l'observabilité** : depuis un log d'erreur, on retrouve la trace complète de la requête.

## 4. Bloc 3 — Analyse, visualisation et alerting

### Tableaux de bord Grafana (provisionnés automatiquement)

- **Performance et expérience utilisateur** : disponibilité, requêtes/s, latence p50/p95/p99, taux d'erreurs 5xx, **score Apdex** (T = 250 ms), CPU/RAM du Webmail, des conteneurs et de l'hôte, utilisateurs virtuels k6, logs.
- **Sécurité DevSecOps et incidents** : statut de la Security Gate, vulnérabilités par criticité et par contrôle, alertes actives, tentatives de connexion (brute force), erreurs 4xx/5xx, événements de sécurité (logs).

### Règles d'alerte (`monitoring/prometheus/alert.rules.yml`)

| Alerte | Condition | Sévérité |
|---|---|---|
| WebmailDown | Service injoignable plus de 30 s | critical |
| LatenceElevee | p95 > 500 ms pendant 1 min | warning |
| TauxErreurs5xx | > 5 % d'erreurs serveur pendant 1 min | critical |
| CPUElevee | CPU > 80 % pendant 1 min | warning |
| MemoireElevee | RAM > 300 Mo pendant 1 min | warning |
| BruteForceSuspecte | > 5 échecs de connexion en 1 min | critical |
| SecurityGateBloquee | Dernier scan bloqué | critical |
| VulnerabilitesCritiques | Au moins une vulnérabilité critique | critical |

Alertmanager envoie les notifications **par email** (déclenchement et résolution) dans Mailpit, une boîte mail locale qui permet une démonstration sans compte externe.

## 5. Justification des choix techniques

| Choix | Alternatives | Raison |
|---|---|---|
| Webmail développé (Flask) | Roundcube, SnappyMail | Code maîtrisé : on peut injecter une faille réelle et instrumenter chaque route |
| GitHub Actions | GitLab CI, Jenkins | Intégré au dépôt, gratuit, aucun serveur à maintenir |
| Semgrep | SonarQube, Bandit | Règles personnalisables en YAML, rapide, rapport JSON |
| Trivy | OWASP Dependency-Check, Snyk | Un seul outil pour les dépendances **et** l'image Docker |
| Gitleaks | TruffleHog | Léger, analyse tout l'historique Git |
| OWASP ZAP baseline | Burp Suite | Open source, imposé par le cahier des charges, automatisable |
| Prometheus + Grafana | Zabbix, Datadog | Standard open source, PromQL, provisioning par fichiers |
| Loki + Promtail | ELK | Bien plus léger qu'Elasticsearch, intégré à Grafana |
| Jaeger + OpenTelemetry | Zipkin | Standard OpenTelemetry, interface de recherche de traces |
| k6 | JMeter | Scénarios en JavaScript, export direct vers Prometheus |
| Mailpit | SMTP externe | Démonstration des notifications sans compte ni mot de passe |

## 6. Résultats obtenus

| Mesure | Résultat |
|---|---|
| Tests unitaires | 10 / 10 réussis |
| Pipeline sur code sain | 9 / 9 jobs réussis |
| SAST sur code sain | 0 finding (154 règles) |
| SAST sur code avec faille injectée | 3 findings dont 2 High (règle maison + règle officielle `tainted-sql-string`) : pipeline bloquée |
| Secrets | 0 fuite sur tout l'historique Git |
| Test de charge (50 utilisateurs, 3 min) | 11 136 requêtes, 61 req/s, p95 = 125 ms, moyenne 31 ms, 0 % d'erreurs |
| Seuils k6 (p95 < 500 ms, erreurs < 1 %) | respectés |

### Incidents réels détectés pendant le projet

1. **Publication GHCR refusée** (`denied`) : diagnostic dans les logs du job 8, puis correction des permissions du workflow et ajout du label `org.opencontainers.image.source`.
2. **Webmail en crash au démarrage** (`ModuleNotFoundError: pkg_resources`, dépendance d'OpenTelemetry absente de l'image slim) : alerte `WebmailDown` reçue par email, diagnostic par `docker compose logs`, correction par l'ajout de `setuptools`, puis email `RESOLVED` reçu automatiquement.

Ces deux incidents illustrent la boucle complète **détection, notification, diagnostic, correction, confirmation**