"""Testes de segurança na camada HTTP (rodam no CI com FastAPI instalado)."""

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient

from app import main
from app.security import RateLimiter


@pytest.fixture()
def client():
    main.bank = main.Bank()
    main.login_limiter = RateLimiter(limit=5, window_s=60)
    return TestClient(main.app, raise_server_exceptions=False)


def token(client, user="alice", pw="alice-S3nha!"):
    r = client.post("/auth/token", json={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_happy_path_transfer(client):
    h = token(client) | {"Idempotency-Key": "api-1"}
    r = client.post("/transfers", headers=h, json={"from_account": "A-1001", "to_account": "A-2002", "amount": "10.50"})
    assert r.status_code == 201
    assert r.json()["status"] == "pending"


def test_requires_authentication(client):
    assert client.get("/accounts/A-1001").status_code == 401


def test_tm01_bola_over_http(client):
    assert client.get("/accounts/A-2002", headers=token(client)).status_code == 404


def test_tm02_login_rate_limited_over_http(client):
    codes = [client.post("/auth/token", json={"username": "alice", "password": "errada"}).status_code for _ in range(7)]
    assert codes[:5] == [401] * 5
    assert codes[5:] == [429, 429]


def test_tm09_errors_do_not_leak(client, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("SELECT * FROM users -- detalhe interno")

    monkeypatch.setattr(main.bank, "get_account", boom)
    r = client.get("/accounts/A-1001", headers=token(client))
    assert r.status_code == 500
    assert "SELECT" not in r.text and "RuntimeError" not in r.text


def test_tm10_security_headers_present(client):
    r = client.get("/healthz")
    for header in (
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Cache-Control",
    ):
        assert header in r.headers, header
    assert "server" not in {k.lower() for k in r.headers}


def test_tm11_oversized_fields_rejected(client):
    h = token(client) | {"Idempotency-Key": "api-2"}
    r = client.post(
        "/transfers",
        headers=h,
        json={"from_account": "A-1001", "to_account": "A-2002", "amount": "1.00", "memo": "x" * 10_000},
    )
    assert r.status_code == 422
    assert client.post("/auth/token", json={"username": "a" * 5000, "password": "x"}).status_code == 422
