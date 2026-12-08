import re

import pytest

from app import create_app


@pytest.fixture
def client(tmp_path):
    app = create_app({"TESTING": True,
                      "DATABASE": str(tmp_path / "test.db"),
                      "LOG_DIR": str(tmp_path / "logs")})
    return app.test_client()


def get_csrf(client, url="/login"):
    html = client.get(url).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)


def login(client, user="alice", password="webmail123"):
    return client.post("/login", data={"username": user, "password": password,
                                       "csrf_token": get_csrf(client)})


def test_health(client):
    assert client.get("/health").get_json() == {"status": "ok"}


def test_inbox_requires_login(client):
    assert client.get("/").status_code == 302


def test_login_success(client):
    assert login(client).status_code == 302
    assert "Réunion projet" in client.get("/").get_data(as_text=True)


def test_login_failure(client):
    assert "Identifiants invalides" in login(client, password="faux").get_data(as_text=True)


def test_csrf_required(client):
    resp = client.post("/login", data={"username": "alice", "password": "webmail123"})
    assert resp.status_code == 400


def test_send_and_receive(client):
    login(client)
    token = get_csrf(client, "/compose")
    client.post("/compose", data={"recipient": "bob", "subject": "Test CI",
                                  "body": "Bonjour", "csrf_token": token})
    client.post("/logout", data={"csrf_token": token})
    login(client, "bob")
    assert "Test CI" in client.get("/").get_data(as_text=True)


def test_search(client):
    login(client)
    assert "Rapport Grafana" in client.get("/search?q=Grafana").get_data(as_text=True)


def test_cannot_read_other_users_message(client):
    login(client, "charlie")
    # Le message 3 va de alice à bob : charlie ne doit pas pouvoir le lire (anti-IDOR)
    assert client.get("/message/3").status_code == 404


def test_security_headers(client):
    resp = client.get("/login")
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "Content-Security-Policy" in resp.headers


def test_metrics(client):
    client.get("/login")
    assert "webmail_http_requests_total" in client.get("/metrics").get_data(as_text=True)