"""Lê o relatório JSON do ZAP e falha se houver alerta de uma regra marcada como FAIL em .zap/rules.tsv."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def load_rules(path: Path) -> dict[str, str]:
    rules = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            rule_id, action, *_ = line.split("\t")
            rules[rule_id] = action
    return rules


def main(report: str, rules_file: str) -> int:
    rules = load_rules(Path(rules_file))
    data = json.loads(Path(report).read_text(encoding="utf-8"))
    alerts = [a for site in data.get("site", []) for a in site.get("alerts", [])]
    risk = {"3": "Alto", "2": "Médio", "1": "Baixo", "0": "Info"}
    lines = ["## DAST: OWASP ZAP", "", "| Regra | Alerta | Risco | Ocorrências | Ação |", "|---|---|---|---|---|"]
    blocking = []
    for a in sorted(alerts, key=lambda a: -int(a.get("riskcode", 0))):
        action = rules.get(a["pluginid"], "WARN")
        if action == "IGNORE":
            continue
        if action == "FAIL":
            blocking.append(a["name"])
        level = risk.get(a.get("riskcode"), "?")
        lines.append(f"| {a['pluginid']} | {a['name']} | {level} | {a.get('count', '?')} | {action} |")
    if not alerts:
        lines.append("| - | Nenhum alerta | - | - | - |")
    lines += ["", f"**Bloqueantes: {len(blocking)}**"]
    text = "\n".join(lines) + "\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(text)
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
