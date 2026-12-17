# ThreatGuard: Threat Modeling as Code + DAST

[![ci](https://github.com/Ds411225/threatguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Ds411225/threatguard/actions/workflows/ci.yml)

Modelagem de ameaças costuma morrer num diagrama de Miro que ninguém atualiza. Aqui ela vira **código revisado por PR e portão de deploy**: cada ameaça STRIDE da API de pagamentos está ligada a um controle e a testes automatizados. Se uma ameaça ficar sem teste passando, o CI bloqueia.

## Como funciona

```mermaid
flowchart LR
  TM[threatmodel/threats.yaml<br/>11 ameaças STRIDE] --> G{Portão}
  T[pytest<br/>testes TM-xx] -->|JUnit XML| G
  G -->|todas cobertas| OK[docs/threat-model.md + deploy]
  G -->|alguma descoberta| X[build reprovado]
  API[Imagem da API] --> ZAP[OWASP ZAP<br/>scan autenticado via OpenAPI]
  ZAP --> ZG{rules.tsv FAIL?}
  INS[INSECURE_DEMO=all<br/>9 falhas OWASP ligadas] --> P[Prova do portão:<br/>tem que reprovar]
```

| Job do CI | O que prova |
|---|---|
| **Lint + testes de segurança** | Ruff e ~25 testes, cada um nomeado pela ameaça que cobre (`test_tm01_...`) |
| **Portão do modelo de ameaças** | Toda ameaça tem mitigação e teste passando; ameaça aceita precisa de justificativa, dono e data de expiração |
| **Prova do portão** | Liga 9 vulnerabilidades de propósito (`INSECURE_DEMO=all`) e exige que o portão barre o build. Um portão que nunca falha não protege nada |
| **DAST com OWASP ZAP** | Sobe o container, pega um token e roda o ZAP API scan autenticado contra o `openapi.json`; regras FAIL quebram o build |
| **Imagem + Trivy** | Container não-root, sem pip/setuptools, sem CVE HIGH/CRITICAL corrigível |

## Ameaças cobertas (OWASP API Top 10 2023)

| ID | Ameaça | Controle |
|---|---|---|
| TM-01 | BOLA: ler conta de outro cliente trocando o ID | Checagem de dono, 404 em vez de 403 |
| TM-02 | Força bruta no login | Rate limit 5/min por IP+usuário, PBKDF2 210k |
| TM-03 | JWT forjado (`alg: none`, adulterado, expirado) | Só HS256, comparação em tempo constante, `iss`/`exp` |
| TM-04 | Mass assignment (`"status": "approved"`) | Allowlist de campos, status definido pelo servidor |
| TM-05 | BFLA: cliente chamando rota de admin | Autorização por papel |
| TM-06 | SSRF no webhook (169.254.169.254, DNS rebinding) | HTTPS, allowlist de domínio, bloqueio de IP privado após resolver |
| TM-07 | SQL injection no filtro do extrato | Query parametrizada |
| TM-08 | Débito duplicado por retry | `Idempotency-Key` obrigatório |
| TM-09 | Vazamento de PII, stack trace e enumeração de usuário | Respostas mínimas, erro genérico, login com custo constante |
| TM-10 | Clickjacking / MIME sniffing / cache | HSTS, CSP, X-Frame-Options, nosniff, no-store |
| TM-11 | Payload gigante (DoS) | Limite de tamanho; resto **aceito** e delegado ao API Gateway até 2027-06-30 |

O relatório completo, com o diagrama de fluxo de dados e zonas de confiança, é gerado em `docs/threat-model.md` a cada build.

## Rodando local

```bash
pip install -r requirements-dev.txt
pytest -v --junitxml=results.xml
python scripts/threat_gate.py --junit results.xml          # portão
INSECURE_DEMO=all pytest -q --junitxml=bad.xml             # versão vulnerável
python scripts/threat_gate.py --junit bad.xml --expect-failures
docker build -t threatguard . && docker run -p 8000:8000 threatguard
```

Usuários de demonstração: `alice` / `bob` (clientes) e `admin`, senhas em `app/bank.py`.

## Adicionando uma ameaça

1. Descreva no `threatmodel/threats.yaml` (STRIDE, OWASP, probabilidade, impacto, mitigação).
2. Escreva o teste `test_tmXX_...` que prova o controle.
3. Abra o PR: sem o teste passando, o portão não deixa entrar.

> `INSECURE_DEMO` existe apenas para o job de prova do portão. Nunca ative em produção.

Licença MIT.
