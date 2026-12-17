"""API HTTP (FastAPI) da ThreatGuard Payments."""

from __future__ import annotations

import logging
from decimal import Decimal

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from .bank import Bank, Forbidden, Invalid, NotFound
from .egress import EgressDenied, validate_webhook_url
from .security import AuthError, Principal, RateLimiter, issue_token, verify_token
from .settings import insecure

log = logging.getLogger("threatguard")
app = FastAPI(title="ThreatGuard Payments API", version="1.0.0")
bank = Bank()
login_limiter = RateLimiter(limit=5, window_s=60)
bearer = HTTPBearer(auto_error=False)

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Resource-Policy": "same-origin",
}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    try:
        response = await call_next(request)
    except Exception as exc:  # nunca vaza stack trace para o cliente
        log.exception("erro não tratado")
        detail = repr(exc) if insecure("errors") else "erro interno"
        response = JSONResponse({"detail": detail}, status_code=500)
    if not insecure("headers"):
        response.headers.update(SECURITY_HEADERS)
    return response


def current_user(cred: HTTPAuthorizationCredentials | None = Depends(bearer)) -> Principal:
    if cred is None:
        raise HTTPException(401, "não autenticado", headers={"WWW-Authenticate": "Bearer"})
    try:
        return verify_token(cred.credentials)
    except AuthError as exc:
        raise HTTPException(401, "token inválido", headers={"WWW-Authenticate": "Bearer"}) from exc


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class TransferIn(BaseModel):
    model_config = ConfigDict(extra="allow")  # campos extras são recusados pela regra de negócio
    from_account: str = Field(pattern=r"^A-\d{4}$")
    to_account: str = Field(pattern=r"^A-\d{4}$")
    amount: Decimal = Field(gt=0, max_digits=12, decimal_places=2)
    memo: str = Field(default="", max_length=140)


class Webhook(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(max_length=2048)


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


@app.post("/auth/token")
def login(body: Login, request: Request) -> dict:
    client = request.client.host if request.client else "unknown"
    if not login_limiter.allow(f"{client}:{body.username}"):
        raise HTTPException(429, "muitas tentativas, tente mais tarde", headers={"Retry-After": "60"})
    try:
        who = bank.authenticate(body.username, body.password)
    except AuthError as exc:
        raise HTTPException(401, "credenciais inválidas") from exc
    return {"access_token": issue_token(who.username, who.role), "token_type": "bearer", "expires_in": 900}


@app.get("/accounts/{account_id}")
def get_account(account_id: str, who: Principal = Depends(current_user)) -> dict:
    try:
        return bank.get_account(who, account_id)
    except NotFound as exc:
        raise HTTPException(404, "conta não encontrada") from exc


@app.get("/accounts/{account_id}/statements")
def statements(account_id: str, memo: str = "", who: Principal = Depends(current_user)) -> list[dict]:
    try:
        return bank.statements(who, account_id, memo[:64])
    except NotFound as exc:
        raise HTTPException(404, "conta não encontrada") from exc


@app.post("/transfers", status_code=201)
def transfer(
    body: TransferIn,
    who: Principal = Depends(current_user),
    idempotency_key: str = Header(default="", alias="Idempotency-Key"),
) -> dict:
    payload = body.model_dump()
    try:
        t = bank.transfer(who, payload, idempotency_key)
    except NotFound as exc:
        raise HTTPException(404, "conta não encontrada") from exc
    except Invalid as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"id": t.id, "from": t.from_account, "to": t.to_account, "amount": str(t.amount), "status": t.status}


@app.post("/webhooks", status_code=201)
def register_webhook(body: Webhook, who: Principal = Depends(current_user)) -> dict:
    try:
        url = validate_webhook_url(body.url)
    except EgressDenied as exc:
        raise HTTPException(422, f"webhook recusado: {exc}") from exc
    return {"owner": who.username, "url": url}


@app.get("/admin/users")
def admin_users(who: Principal = Depends(current_user)) -> list[dict]:
    try:
        return bank.list_users(who)
    except Forbidden as exc:
        raise HTTPException(403, "acesso negado") from exc
