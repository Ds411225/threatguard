"""Regras de negócio da API de pagamentos, com os controles de autorização no lugar certo."""

from __future__ import annotations

import sqlite3
import threading
import uuid
from dataclasses import dataclass
from decimal import Decimal

from .security import AuthError, Principal, hash_password, verify_password
from .settings import insecure

MAX_TRANSFER = Decimal("50000.00")


class NotFound(Exception):
    pass


class Forbidden(Exception):
    pass


class Invalid(Exception):
    pass


@dataclass
class Transfer:
    id: str
    from_account: str
    to_account: str
    amount: Decimal
    status: str


class Bank:
    def __init__(self) -> None:
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        self._lock = threading.Lock()
        self._idempotency: dict[tuple[str, str], Transfer] = {}
        with self._db:
            self._db.executescript(
                """
                CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT, role TEXT, email TEXT);
                CREATE TABLE accounts (id TEXT PRIMARY KEY, owner TEXT, balance TEXT);
                CREATE TABLE transfers (id TEXT PRIMARY KEY, from_account TEXT, to_account TEXT,
                                        amount TEXT, status TEXT, memo TEXT);
                """
            )
        self._seed()

    def _seed(self) -> None:
        users = [
            ("alice", "alice-S3nha!", "customer", "alice@example.com"),
            ("bob", "bob-S3nha!", "customer", "bob@example.com"),
            ("admin", "admin-S3nha!", "admin", "admin@example.com"),
        ]
        with self._db:
            for u, pw, role, email in users:
                self._db.execute("INSERT INTO users VALUES (?, ?, ?, ?)", (u, hash_password(pw), role, email))
            self._db.execute("INSERT INTO accounts VALUES ('A-1001', 'alice', '1500.00')")
            self._db.execute("INSERT INTO accounts VALUES ('A-2002', 'bob', '800.00')")

    # ---------- autenticação ----------
    def authenticate(self, username: str, password: str) -> Principal:
        row = self._db.execute("SELECT password, role FROM users WHERE username = ?", (username,)).fetchone()
        # Mesmo caminho e mesmo custo para usuário inexistente: evita enumeração de usuários.
        stored = row[0] if row else hash_password("usuario-inexistente")
        if not verify_password(password, stored) or not row:
            raise AuthError("credenciais inválidas")
        return Principal(username, row[1])

    # ---------- contas (BOLA) ----------
    def get_account(self, who: Principal, account_id: str) -> dict:
        row = self._db.execute("SELECT id, owner, balance FROM accounts WHERE id = ?", (account_id,)).fetchone()
        if not row:
            raise NotFound()
        if row[1] != who.username and who.role != "admin" and not insecure("bola"):
            raise NotFound()  # 404 em vez de 403: não confirma que a conta existe
        return {"id": row[0], "balance": row[2]}

    def statements(self, who: Principal, account_id: str, memo_filter: str = "") -> list[dict]:
        self.get_account(who, account_id)
        if insecure("sqli"):
            sql = (
                f"SELECT id, to_account, amount, memo FROM transfers WHERE from_account = '{account_id}' "  # noqa: S608
                f"AND memo LIKE '%{memo_filter}%'"
            )
            rows = self._db.execute(sql).fetchall()
        else:
            rows = self._db.execute(
                "SELECT id, to_account, amount, memo FROM transfers WHERE from_account = ? AND memo LIKE ?",
                (account_id, f"%{memo_filter}%"),
            ).fetchall()
        return [{"id": r[0], "to": r[1], "amount": r[2], "memo": r[3]} for r in rows]

    # ---------- transferências ----------
    def transfer(self, who: Principal, payload: dict, idempotency_key: str) -> Transfer:
        allowed = {"from_account", "to_account", "amount", "memo"}
        extra = set(payload) - allowed
        if extra and not insecure("massassign"):
            raise Invalid(f"campos não permitidos: {sorted(extra)}")
        if not idempotency_key or len(idempotency_key) > 64:
            raise Invalid("Idempotency-Key obrigatório")
        key = (who.username, idempotency_key)
        with self._lock:
            if key in self._idempotency:
                return self._idempotency[key]
            try:
                amount = Decimal(str(payload["amount"])).quantize(Decimal("0.01"))
            except Exception as exc:
                raise Invalid("valor inválido") from exc
            if amount <= 0 or amount > MAX_TRANSFER:
                raise Invalid("valor fora do limite")
            src = self.get_account(who, payload["from_account"])
            if payload["to_account"] == payload["from_account"]:
                raise Invalid("contas iguais")
            if not self._db.execute("SELECT 1 FROM accounts WHERE id = ?", (payload["to_account"],)).fetchone():
                raise NotFound()
            if Decimal(src["balance"]) < amount:
                raise Invalid("saldo insuficiente")
            status = payload.get("status", "pending") if insecure("massassign") else "pending"
            t = Transfer(str(uuid.uuid4()), payload["from_account"], payload["to_account"], amount, status)
            with self._db:
                self._db.execute(
                    "UPDATE accounts SET balance = ? WHERE id = ?",
                    (str(Decimal(src["balance"]) - amount), t.from_account),
                )
                self._db.execute(
                    "INSERT INTO transfers VALUES (?, ?, ?, ?, ?, ?)",
                    (t.id, t.from_account, t.to_account, str(amount), status, str(payload.get("memo", ""))[:140]),
                )
            self._idempotency[key] = t
            return t

    # ---------- administração (BFLA) ----------
    def list_users(self, who: Principal) -> list[dict]:
        if who.role != "admin" and not insecure("bfla"):
            raise Forbidden()
        rows = self._db.execute("SELECT username, role FROM users ORDER BY username").fetchall()
        # Exposição mínima: sem e-mail nem hash de senha.
        return [{"username": r[0], "role": r[1]} for r in rows]
