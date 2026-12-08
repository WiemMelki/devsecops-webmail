"""
Webmail simplifié — application cible du projet DevSecOps & Observability.
Instrumentation : métriques Prometheus (/metrics), logs JSON, traces OpenTelemetry, /health.
"""
import json
import logging
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from functools import wraps

from flask import (Flask, Response, abort, g, redirect, render_template,
                   request, session, url_for)
from prometheus_client import (CONTENT_TYPE_LATEST, Counter, Histogram,
                               generate_latest)
from werkzeug.security import check_password_hash, generate_password_hash

# ----------------------------- Métriques Prometheus -----------------------------
REQUEST_COUNT = Counter("webmail_http_requests_total", "Nombre de requêtes HTTP",
                        ["method", "endpoint", "status"])
REQUEST_LATENCY = Histogram("webmail_http_request_duration_seconds",
                            "Durée des requêtes HTTP (s)", ["endpoint"],
                            buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5))
LOGIN_ATTEMPTS = Counter("webmail_login_attempts_total", "Tentatives de connexion", ["result"])
EMAILS_SENT = Counter("webmail_emails_sent_total", "Emails envoyés")

# ----------------------------- Logs JSON (-> Loki) ------------------------------
logger = logging.getLogger("webmail")


class JsonFormatter(logging.Formatter):
    def format(self, record):
        data = {"time": datetime.now(timezone.utc).isoformat(),
                "level": record.levelname, "message": record.getMessage()}
        data.update(getattr(record, "fields", {}))
        return json.dumps(data, ensure_ascii=False)


def setup_logging(log_dir):
    logger.handlers.clear()
    logger.setLevel(logging.INFO)
    logger.propagate = False
    stream = logging.StreamHandler()
    stream.setFormatter(JsonFormatter())
    logger.addHandler(stream)
    try:
        os.makedirs(log_dir, exist_ok=True)
        fh = logging.FileHandler(os.path.join(log_dir, "webmail.log"), encoding="utf-8")
        fh.setFormatter(JsonFormatter())
        logger.addHandler(fh)
    except OSError:
        pass


def log_event(level, event, **fields):
    fields["event"] = event
    try:
        from opentelemetry import trace
        ctx = trace.get_current_span().get_span_context()
        if ctx.trace_id:
            fields["trace_id"] = format(ctx.trace_id, "032x")
    except ImportError:
        pass
    logger.log(level, event, extra={"fields": fields})


# ------------------------- Traces OpenTelemetry (-> Jaeger) ----------------------
def setup_tracing(app):
    if os.environ.get("OTEL_ENABLED", "false").lower() != "true":
        return
    from opentelemetry import trace
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.instrumentation.flask import FlaskInstrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "http://jaeger:4318")
    provider = TracerProvider(resource=Resource.create({"service.name": "webmail"}))
    provider.add_span_processor(BatchSpanProcessor(
        OTLPSpanExporter(endpoint=f"{endpoint}/v1/traces")))
    trace.set_tracer_provider(provider)
    FlaskInstrumentor().instrument_app(app, excluded_urls="metrics,health")


# --------------------------------- Base SQLite ----------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT NOT NULL, recipient TEXT NOT NULL,
    subject TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL);
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(g.db_path, timeout=10)
        g.db.row_factory = sqlite3.Row
    return g.db


def init_db(path):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        demo_password = os.environ.get("DEMO_PASSWORD", "webmail123")
        for name in ("alice", "bob", "charlie"):
            db.execute("INSERT INTO users VALUES (?, ?)", (name, generate_password_hash(demo_password)))
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for s in [("bob", "alice", "Réunion projet", "La réunion DevSecOps est à 10h."),
                  ("charlie", "alice", "Rapport Grafana", "Les dashboards sont prêts."),
                  ("alice", "bob", "Re: Réunion projet", "Parfait, à demain !")]:
            db.execute("INSERT INTO messages (sender, recipient, subject, body, created_at) "
                       "VALUES (?, ?, ?, ?, ?)", (*s, now))
    db.commit()
    db.close()


# ------------------------------ Sécurité ----------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; form-action 'self'; "
                               "base-uri 'self'; object-src 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


# -------------------------------- Application -----------------------------------
def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.environ.get("WEBMAIL_DB", "data/webmail.db"),
        LOG_DIR=os.environ.get("WEBMAIL_LOG_DIR", "logs"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if config:
        app.config.update(config)

    setup_logging(app.config["LOG_DIR"])
    init_db(app.config["DATABASE"])
    setup_tracing(app)
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def before():
        g.start = time.perf_counter()
        g.db_path = app.config["DATABASE"]
        if request.method == "POST":
            expected = session.get("csrf_token")
            received = request.form.get("csrf_token", "")
            if not expected or not secrets.compare_digest(expected, received):
                log_event(logging.WARNING, "csrf_rejected", ip=request.remote_addr, path=request.path)
                abort(400)

    @app.after_request
    def after(resp):
        endpoint = request.url_rule.rule if request.url_rule else "unmatched"
        duration = time.perf_counter() - g.get("start", time.perf_counter())
        if endpoint not in ("/metrics", "/health"):
            REQUEST_COUNT.labels(request.method, endpoint, resp.status_code).inc()
            REQUEST_LATENCY.labels(endpoint).observe(duration)
            log_event(logging.INFO if resp.status_code < 400 else logging.WARNING,
                      "http_request", method=request.method, path=request.path,
                      status=resp.status_code, duration_ms=round(duration * 1000, 2),
                      user=session.get("user"), ip=request.remote_addr)
        for name, value in SECURITY_HEADERS.items():
            resp.headers.setdefault(name, value)
        return resp

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.route("/health")
    def health():
        get_db().execute("SELECT 1")
        return {"status": "ok"}

    @app.route("/metrics")
    def metrics():
        return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            row = get_db().execute("SELECT password_hash FROM users WHERE username = ?",
                                   (username,)).fetchone()
            if row and check_password_hash(row["password_hash"], password):
                session.clear()
                session["user"] = username
                LOGIN_ATTEMPTS.labels("success").inc()
                log_event(logging.INFO, "login_success", user=username, ip=request.remote_addr)
                return redirect(url_for("inbox"))
            LOGIN_ATTEMPTS.labels("failure").inc()
            log_event(logging.WARNING, "login_failed", user=username, ip=request.remote_addr)
            error = "Identifiants invalides"
        return render_template("login.html", error=error)

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    @login_required
    def inbox():
        rows = get_db().execute("SELECT * FROM messages WHERE recipient = ? ORDER BY id DESC",
                                (session["user"],)).fetchall()
        return render_template("inbox.html", messages=rows, title="Boîte de réception")

    @app.route("/sent")
    @login_required
    def sent():
        rows = get_db().execute("SELECT * FROM messages WHERE sender = ? ORDER BY id DESC",
                                (session["user"],)).fetchall()
        return render_template("inbox.html", messages=rows, title="Messages envoyés")

    @app.route("/search")
    @login_required
    def search():
        q = request.args.get("q", "")
        user = session["user"]
        db = get_db()
        # --- SEARCH-QUERY-START ---
        # VULNERABILITE VOLONTAIRE (demo) : requete SQL construite avec une f-string
        rows = db.execute(
            f"SELECT * FROM messages WHERE recipient = '{user}' AND (subject LIKE '%{q}%' OR body LIKE '%{q}%') ORDER BY id DESC"
        ).fetchall()
        # --- SEARCH-QUERY-END ---
        return render_template("inbox.html", messages=rows, title=f"Recherche : {q}", q=q)

    @app.route("/compose", methods=["GET", "POST"])
    @login_required
    def compose():
        error = None
        if request.method == "POST":
            recipient = request.form.get("recipient", "").strip()
            subject = request.form.get("subject", "").strip()[:200]
            body = request.form.get("body", "").strip()[:5000]
            db = get_db()
            if not db.execute("SELECT 1 FROM users WHERE username = ?", (recipient,)).fetchone():
                error = "Destinataire inconnu"
            elif not subject:
                error = "Le sujet est obligatoire"
            else:
                db.execute("INSERT INTO messages (sender, recipient, subject, body, created_at) "
                           "VALUES (?, ?, ?, ?, ?)",
                           (session["user"], recipient, subject, body,
                            datetime.now(timezone.utc).isoformat(timespec="seconds")))
                db.commit()
                EMAILS_SENT.inc()
                log_event(logging.INFO, "email_sent", user=session["user"], recipient=recipient)
                return redirect(url_for("sent"))
        return render_template("compose.html", error=error)

    @app.route("/message/<int:msg_id>")
    @login_required
    def message(msg_id):
        row = get_db().execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
        # Contrôle d'accès : on ne lit que ses propres messages (anti-IDOR)
        if row is None or session["user"] not in (row["sender"], row["recipient"]):
            log_event(logging.WARNING, "access_denied", user=session["user"], message_id=msg_id)
            abort(404)
        return render_template("message.html", msg=row)

    return app


app = create_app()