"""Portão do modelo de ameaças.

Lê threatmodel/threats.yaml e o resultado dos testes (JUnit XML) e verifica:
- toda ameaça tem mitigação e pelo menos um teste;
- todo teste citado existe e PASSOU;
- ameaça aceita tem justificativa, dono e data de expiração ainda válida.
Gera docs/threat-model.md (tabela + diagrama de fluxo de dados em Mermaid).

Uso: python scripts/threat_gate.py --junit results.xml [--expect-failures]
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RISK = {
    ("high", "high"): "Crítico",
    ("high", "medium"): "Alto",
    ("medium", "high"): "Alto",
    ("medium", "medium"): "Médio",
    ("low", "high"): "Médio",
    ("high", "low"): "Médio",
}


def load_results(junit: Path) -> dict[str, str]:
    results: dict[str, str] = {}
    for case in ET.parse(junit).getroot().iter("testcase"):  # noqa: S314
        name = re.sub(r"\[.*\]$", "", case.get("name", ""))
        if case.find("failure") is not None or case.find("error") is not None:
            outcome = "failed"
        elif case.find("skipped") is not None:
            outcome = "skipped"
        else:
            outcome = "passed"
        # parametrizado: basta uma variação falhar (ou ser pulada) para o teste não contar como passou
        rank = {"passed": 0, "skipped": 1, "failed": 2}
        if rank[outcome] >= rank.get(results.get(name, "passed"), 0):
            results[name] = outcome
    return results


def evaluate(model: dict, results: dict[str, str], today: dt.date) -> list[dict]:
    rows = []
    for t in model["threats"]:
        problems = []
        if not t.get("mitigation"):
            problems.append("sem mitigação")
        tests = t.get("tests") or []
        if not tests:
            problems.append("sem teste")
        outcomes = {name: results.get(name, "missing") for name in tests}
        for name, outcome in outcomes.items():
            if outcome != "passed":
                problems.append(f"{name}: {outcome}")
        if t["status"] == "accepted":
            acc = t.get("acceptance") or {}
            if not all(acc.get(k) for k in ("reason", "owner", "expires")):
                problems.append("aceite sem justificativa/dono/expiração")
            elif dt.date.fromisoformat(str(acc["expires"])) < today:
                problems.append(f"aceite expirado em {acc['expires']}")
        rows.append(
            {**t, "risk": RISK.get((t["likelihood"], t["impact"]), "Baixo"), "outcomes": outcomes, "problems": problems}
        )
    return rows


def render(model: dict, rows: list[dict]) -> str:
    covered = sum(not r["problems"] for r in rows)
    lines = [
        f"# Modelo de ameaças: {model['system']}",
        "",
        f"Gerado pelo CI a partir de `threatmodel/threats.yaml`. **Cobertura: {covered}/{len(rows)} ameaças "
        "com mitigação e testes passando.**",
        "",
        "## Fluxo de dados",
        "",
        "```mermaid",
        "flowchart LR",
    ]
    zones: dict[str, list[dict]] = {}
    for c in model["components"]:
        zones.setdefault(c["zone"], []).append(c)
    for zone, comps in zones.items():
        lines.append(f"  subgraph {zone.upper()}[Zona: {zone}]")
        lines += [f"    {c['id']}[{c['name']}]" for c in comps]
        lines.append("  end")
    lines += [f"  {f['from']} -->|{f['label']}| {f['to']}" for f in model["flows"]]
    lines += [
        "```",
        "",
        "## Ameaças",
        "",
        "| ID | Ameaça | STRIDE | OWASP | Risco | Status | Testes | Resultado |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        ok = "✅" if not r["problems"] else "❌ " + "; ".join(r["problems"])
        lines.append(
            f"| {r['id']} | {r['title']} | {', '.join(r['stride'])} | {r['owasp']} | {r['risk']} | "
            f"{r['status']} | {len(r['outcomes'])} | {ok} |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--junit", required=True)
    parser.add_argument("--model", default=str(ROOT / "threatmodel" / "threats.yaml"))
    parser.add_argument("--out", default=str(ROOT / "docs" / "threat-model.md"))
    parser.add_argument(
        "--expect-failures", action="store_true", help="modo prova do portão: passa só se ameaças ficarem descobertas"
    )
    args = parser.parse_args()

    model = yaml.safe_load(Path(args.model).read_text(encoding="utf-8"))
    rows = evaluate(model, load_results(Path(args.junit)), dt.date.today())
    report = render(model, rows)
    failing = [r["id"] for r in rows if r["problems"]]

    if args.expect_failures:
        print(f"Ameaças descobertas no build inseguro: {failing}")
        summary = (
            f"## Prova do portão\n\nBuild propositalmente vulnerável: "
            f"**{len(failing)} ameaças barradas** ({', '.join(failing)}).\n"
        )
        ok = len(failing) >= 5
    else:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(report, encoding="utf-8")
        print(report)
        summary = report
        ok = not failing
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(summary)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
