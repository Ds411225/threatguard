"""Primitivas de segurança: hash de senha, JWT (HS256) e rate limit.

Implementadas só com a biblioteca padrão para ficarem auditáveis e testáveis sem dependências.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass

from .settings import insecure

ISSUER = "threatguard"
TOKEN_TTL_S = 900
_SECRET = os.environ.get("JWT_SECRET") or secrets.token_urlsafe(48)
_PBKDF2_ROUNDS = 210_000


class AuthError(Exception):
    pass


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _PBKDF2_ROUNDS)
    return f"pbkdf2_sha256${_PBKDF2_ROUNDS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    _, rounds, salt_hex, digest_hex = stored.split("$")
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(rounds))
    return hmac.compare_digest(digest.hex(), digest_hex)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue_token(subject: str, role: str, now: float | None = None) -> str:
    now = now or time.time()
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64(
        json.dumps(
            {"sub": subject, "role": role, "iss": ISSUER, "iat": int(now), "exp": int(now) + TOKEN_TTL_S}
        ).encode()
    )
    signature = _b64(hmac.new(_SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest())
    return f"{header}.{payload}.{signature}"


@dataclass(frozen=True)
class Principal:
    username: str
    role: str


def verify_token(token: str, now: float | None = None) -> Principal:
    try:
        header_b64, payload_b64, signature = token.split(".")
        header = json.loads(_unb64(header_b64))
        claims = json.loads(_unb64(payload_b64))
    except (ValueError, json.JSONDecodeError) as exc:
        raise AuthError("token malformado") from exc

    if header.get("alg") == "none" and insecure("jwt-none"):
        return Principal(claims["sub"], claims.get("role", "customer"))
    if header.get("alg") != "HS256":
        raise AuthError("algoritmo não permitido")
    expected = _b64(hmac.new(_SECRET.encode(), f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(expected, signature):
        raise AuthError("assinatura inválida")
    if claims.get("iss") != ISSUER:
        raise AuthError("emissor inválido")
    if (now or time.time()) >= claims.get("exp", 0):
        raise AuthError("token expirado")
    return Principal(claims["sub"], claims["role"])


class RateLimiter:
    """Janela deslizante por chave (IP ou usuário). Protege o login contra força bruta."""

    def __init__(self, limit: int, window_s: float):
        self.limit = limit
        self.window_s = window_s
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> bool:
        if insecure("ratelimit"):
            return True
        now = now or time.monotonic()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] >= self.window_s:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True
