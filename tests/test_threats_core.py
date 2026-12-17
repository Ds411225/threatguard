"""Testes de segurança ligados às ameaças do threatmodel/threats.yaml (camada de negócio)."""

import base64
import json
import time

import pytest

from app.bank import Bank, Forbidden, Invalid, NotFound
from app.egress import EgressDenied, validate_webhook_url
from app.security import AuthError, Principal, RateLimiter, hash_password, issue_token, verify_token

ALICE = Principal("alice", "customer")
BOB = Principal("bob", "customer")
ADMIN = Principal("admin", "admin")


@pytest.fixture()
def bank():
    return Bank()


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


# TM-01 BOLA
def test_tm01_bola_other_customer_account_is_404(bank):
    assert bank.get_account(ALICE, "A-1001")["balance"] == "1500.00"
    with pytest.raises(NotFound):
        bank.get_account(ALICE, "A-2002")


def test_tm01_bola_statements_of_other_customer(bank):
    with pytest.raises(NotFound):
        bank.statements(BOB, "A-1001")


# TM-02 força bruta
def test_tm02_password_hash_is_slow_and_salted():
    h1, h2 = hash_password("x"), hash_password("x")
    assert h1 != h2
    assert int(h1.split("$")[1]) >= 200_000


def test_tm02_login_rate_limited():
    limiter = RateLimiter(limit=5, window_s=60)
    results = [limiter.allow("1.2.3.4:alice", now=100.0 + i) for i in range(7)]
    assert results == [True] * 5 + [False] * 2
    assert limiter.allow("1.2.3.4:alice", now=200.0)


# TM-03 tokens
def test_tm03_alg_none_rejected():
    claims = {"sub": "admin", "role": "admin", "iss": "threatguard", "exp": 9999999999}
    forged = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64(claims)}."
    with pytest.raises(AuthError):
        verify_token(forged)


def test_tm03_tampered_token_rejected():
    header, _, sig = issue_token("alice", "customer").split(".")
    evil = _b64({"sub": "alice", "role": "admin", "iss": "threatguard", "exp": int(time.time()) + 600})
    with pytest.raises(AuthError):
        verify_token(f"{header}.{evil}.{sig}")


def test_tm03_expired_token_rejected():
    token = issue_token("alice", "customer", now=time.time() - 3600)
    with pytest.raises(AuthError):
        verify_token(token)


# TM-04 mass assignment
def test_tm04_extra_fields_rejected(bank):
    payload = {"from_account": "A-1001", "to_account": "A-2002", "amount": "10.00", "status": "approved"}
    with pytest.raises(Invalid):
        bank.transfer(ALICE, payload, "k-tm04")


# TM-05 BFLA
def test_tm05_customer_cannot_list_users(bank):
    with pytest.raises(Forbidden):
        bank.list_users(ALICE)
    assert {u["username"] for u in bank.list_users(ADMIN)} == {"alice", "bob", "admin"}


# TM-06 SSRF
@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://localhost/admin",
        "file:///etc/passwd",
        "https://evil.com@hooks.slack.com/x",
    ],
)
def test_tm06_ssrf_metadata_blocked(url):
    with pytest.raises(EgressDenied):
        validate_webhook_url(url, resolver=lambda h: ["93.184.216.34"])


def test_tm06_ssrf_dns_rebinding_to_private_ip_blocked():
    with pytest.raises(EgressDenied):
        validate_webhook_url("https://evil.example-partner.com/hook", resolver=lambda h: ["10.0.0.5"])
    ok = validate_webhook_url("https://api.example-partner.com/hook", resolver=lambda h: ["93.184.216.34"])
    assert ok.endswith("/hook")


# TM-07 SQL injection
def test_tm07_sql_injection_in_memo_filter(bank):
    bank.transfer(
        ALICE, {"from_account": "A-1001", "to_account": "A-2002", "amount": "5.00", "memo": "aluguel"}, "k-tm07a"
    )
    bank.transfer(
        BOB, {"from_account": "A-2002", "to_account": "A-1001", "amount": "7.00", "memo": "segredo-do-bob"}, "k-tm07b"
    )
    leaked = bank.statements(ALICE, "A-1001", "' OR '1'='1")
    assert all(row["memo"] != "segredo-do-bob" for row in leaked)
    assert leaked == []


# TM-08 idempotência
def test_tm08_idempotency_prevents_double_debit(bank):
    payload = {"from_account": "A-1001", "to_account": "A-2002", "amount": "100.00"}
    t1 = bank.transfer(ALICE, dict(payload), "pedido-123")
    t2 = bank.transfer(ALICE, dict(payload), "pedido-123")
    assert t1.id == t2.id
    assert bank.get_account(ALICE, "A-1001")["balance"] == "1400.00"
    assert t1.status == "pending"


# TM-09 exposição de dados
def test_tm09_admin_listing_has_no_pii(bank):
    for user in bank.list_users(ADMIN):
        assert set(user) == {"username", "role"}


def test_tm09_login_does_not_enumerate_users(bank):
    with pytest.raises(AuthError) as unknown:
        bank.authenticate("nao-existe", "x")
    with pytest.raises(AuthError) as wrong:
        bank.authenticate("alice", "senha-errada")
    assert str(unknown.value) == str(wrong.value)
