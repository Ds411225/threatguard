"""Configuração.

INSECURE_DEMO liga, de propósito, falhas conhecidas (ex.: "bola,ssrf"). Existe só para o job
"prova do portão" do CI demonstrar que os testes de segurança reprovam um build vulnerável.
Nunca é usado na imagem publicada.
"""

from __future__ import annotations

import os

KNOWN_FLAWS = {"bola", "bfla", "ssrf", "massassign", "ratelimit", "jwt-none", "headers", "sqli", "errors"}


def insecure(flaw: str) -> bool:
    raw = os.environ.get("INSECURE_DEMO", "")
    enabled = {f.strip() for f in raw.split(",") if f.strip()}
    if "all" in enabled:
        enabled = KNOWN_FLAWS
    return flaw in enabled
