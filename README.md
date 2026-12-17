# AppSec Pipeline Lab — SAST · SCA · DAST

[![SAST - Semgrep](https://github.com/4ndr4d3/appsec-pipeline-lab/actions/workflows/sast.yml/badge.svg)](https://github.com/4ndr4d3/appsec-pipeline-lab/actions/workflows/sast.yml)
[![SCA - pip-audit](https://github.com/4ndr4d3/appsec-pipeline-lab/actions/workflows/sca.yml/badge.svg)](https://github.com/4ndr4d3/appsec-pipeline-lab/actions/workflows/sca.yml)
[![DAST - OWASP ZAP Baseline](https://github.com/4ndr4d3/appsec-pipeline-lab/actions/workflows/dast.yml/badge.svg)](https://github.com/4ndr4d3/appsec-pipeline-lab/actions/workflows/dast.yml)
[![CodeQL](https://github.com/4ndr4d3/appsec-pipeline-lab/actions/workflows/codeql.yml/badge.svg)](https://github.com/4ndr4d3/appsec-pipeline-lab/actions/workflows/codeql.yml)

Laboratório prático de **Application Security**: um app web pequeno e
**intencionalmente vulnerável** (só roda em `localhost`), um pipeline de
segurança completo rodando contra ele — **SAST** com Semgrep, **SCA** com
pip-audit/Dependabot e **DAST** com OWASP ZAP —, triagem dos achados e a
**versão corrigida** para comparar antes/depois.

> ⚠️ `app.py` é vulnerável de propósito, para estudo. Nunca exponha na
> internet. Todos os segredos no código são falsos e rotulados como lab.

**Demo interativa:** abra [`demo.html`](demo.html) no navegador (funciona
offline e via GitHub Pages) para explorar o pipeline, os findings e um
playground simulado das vulnerabilidades.

## Objetivo

Sair do "conheço SAST/DAST/SCA de ouvir falar" para experiência prática e
verificável: instalar as ferramentas, rodar contra código real, triar
finding (incluindo falso positivo), corrigir e provar com re-scan que
zerou.

## Arquitetura do pipeline

```
                 ┌─────────────┐   ┌──────────────┐   ┌─────────────┐
  app.py ───────►│ SAST        │   │ SCA          │   │ DAST        │
  (vulnerável)   │ Semgrep     │   │ pip-audit +  │   │ OWASP ZAP   │
                 │ + regras    │   │ Dependabot   │   │ Baseline    │
                 │   próprias  │   │              │   │ (CI)        │
                 └──────┬──────┘   └──────┬───────┘   └──────┬──────┘
                        └────────► triagem ◄────────────────┘
                                      │
                        app_secure.py (remediação) ──► re-scan: 0 findings
```

| Estágio | Ferramenta | Onde roda | Workflow |
|---|---|---|---|
| SAST | Semgrep (`p/default`, `p/python`, `p/owasp-top-ten` + regras próprias em `.semgrep/`) e CodeQL | local + CI | `sast.yml`, `codeql.yml` |
| SCA | pip-audit + Dependabot | local + CI (semanal) | `sca.yml`, `dependabot.yml` |
| DAST | OWASP ZAP Baseline + `dast_check.py` (check leve local) | CI + local | `dast.yml` |

## O app de laboratório

Python puro (stdlib, sem dependências para rodar), SQLite em memória,
bind só em `127.0.0.1`. Vulnerabilidades plantadas e rotuladas no código:

| # | Vulnerabilidade | CWE | Onde |
|---|---|---|---|
| 1 | SQL Injection | CWE-89 | `/user?id=` e `/login` |
| 2 | XSS refletido | CWE-79 | `/search?q=` |
| 3 | Segredo hardcoded (falso) | CWE-798 | `FAKE_API_KEY` |
| 4 | Sem security headers | CWE-693 | todas as respostas |
| 5 | Dependências desatualizadas | CWE-1104 | `requirements.txt` |

`app_secure.py` corrige uma a uma: queries parametrizadas, `html.escape`,
segredo via variável de ambiente, security headers e
`requirements-secure.txt` atualizado.

## Como rodar localmente (Ubuntu)

```bash
git clone https://github.com/4ndr4d3/appsec-pipeline-lab.git
cd appsec-pipeline-lab

# 1. Subir o app vulnerável e o corrigido (terminais separados)
python3 app.py          # http://127.0.0.1:5000
python3 app_secure.py   # http://127.0.0.1:5001

# 2. Smoke test antes/depois (8 checks)
python3 tests/smoke_test.py

# 3. Ferramentas em venv
python3 -m venv .venv && source .venv/bin/activate
pip install semgrep pip-audit

# 4. SAST
semgrep scan --config p/default --config p/python \
  --config p/owasp-top-ten --config .semgrep/lab-rules.yml app.py
semgrep scan --config p/default --config .semgrep/lab-rules.yml app_secure.py

# 5. SCA
pip-audit -r requirements.txt
pip-audit -r requirements-secure.txt

# 6. DAST leve (app rodando) e ZAP de verdade (precisa Java 17+)
python3 dast_check.py 5000
python3 dast_check.py 5001
zap.sh -cmd -quickurl http://127.0.0.1:5000 -quickout zap.html -quickprogress
```

## Resultados reais (16/12/2026)

Relatórios brutos em [`reports/`](reports/). Versões: Semgrep 1.189.0,
pip-audit 2.10.1, ZAP 2.16.1 (ver nota abaixo).

### SAST — Semgrep: 9 findings no app vulnerável, 0 no corrigido

| Finding | Regra | Linha | Severidade | Triagem |
|---|---|---|---|---|
| Segredo hardcoded | `lab-hardcoded-secret` (própria) | 22, 23 | ERROR | Verdadeiro (valor falso de lab) |
| XSS refletido (taint) | `lab-reflected-xss` (própria) | 62, 69, 99 | ERROR | Verdadeiro |
| SQL formatada | `formatted-sql-query` | 68, 94 | WARNING | Verdadeiro |
| SQL raw query | `sqlalchemy-execute-raw-query` | 68, 94 | ERROR | **Falso positivo** — duplicado do item acima; o código usa `sqlite3`, não SQLAlchemy |

Lição de triagem: as regras públicas `p/python`/`p/owasp-top-ten` **não**
pegaram nada neste app (não cobrem `http.server` da stdlib); quem pegou
SQLi foi o `p/default`, e XSS/segredo só apareceram com as regras próprias
em `.semgrep/lab-rules.yml` — escrever regra é parte do trabalho de AppSec.

### SCA — pip-audit: 5 pacotes vulneráveis, 24 vulnerabilidades únicas

| Pacote | Versão | Vulnerabilidades (PYSEC únicos) | Correção |
|---|---|---|---|
| requests | 2.19.1 | 5 | ≥ 2.32.4 |
| urllib3 | 1.23 | 12 | ≥ 2.2.2 |
| PyYAML | 5.3.1 | 1 | ≥ 5.4 |
| Flask | 0.12.2 | 4 | ≥ 2.3.2 |
| idna (transitiva) | 2.7 | 2 | ≥ 3.7 |

`requirements-secure.txt` re-auditado: **0 vulnerabilidades**. O Dependabot
(`.github/dependabot.yml`) mantém isso vigiado semanalmente.

### DAST — 7 alertas no vulnerável, 0 no corrigido

`dast_check.py` contra o app rodando: **3 High** (XSS refletido, SQLi,
login bypass via SQLi) + **4 Low** (CSP, X-Content-Type-Options,
X-Frame-Options e Referrer-Policy ausentes). Na versão corrigida: 0.

O **OWASP ZAP Baseline** roda no CI (`dast.yml`, action oficial contra o
app subido no runner). Localmente ele foi instalado e executado, mas a VM
usada para montar o lab bloqueou a conexão do processo Java ao localhost —
detalhes e o erro exato em [`reports/ZAP-NOTA.md`](reports/ZAP-NOTA.md).
No Ubuntu, o comando da seção anterior roda direto.

### Antes/depois

| Check | `app.py` | `app_secure.py` |
|---|---|---|
| Semgrep findings | 9 | **0** |
| pip-audit vulnerabilidades | 24 únicas | **0** |
| DAST alertas | 7 | **0** |
| Smoke test (`tests/smoke_test.py`) | vulnerável como esperado | 8/8 checks OK |

## Triagem e remediação

- **Falsos positivos:** 2 findings do Semgrep (`sqlalchemy-execute-raw-query`)
  duplicavam o SQLi já reportado e citavam uma biblioteca que o código nem
  usa. Marcados como FP, sem suprimir a regra.
- **Duplicados no SCA:** o pip-audit lista 47 entradas porque cada
  vulnerabilidade aparece com aliases; são 24 únicas. Contar alias como
  CVE infla relatório — triagem é também não inflar número.
- **Correções:** parametrizar query (não "escapar na mão"), escapar saída
  com `html.escape`, segredo fora do código, headers em toda resposta e
  atualizar dependência até o re-scan zerar — provado nos relatórios
  `*-secure-2026-12-16.json`.

## Como descrever no currículo / LinkedIn (honesto)

**PT:** "Projeto prático de AppSec: construí um pipeline SAST/SCA/DAST
(Semgrep com regras customizadas, pip-audit/Dependabot, OWASP ZAP no
GitHub Actions) contra um app web intencionalmente vulnerável, com triagem
de findings — incluindo falso positivo — e remediação verificada por
re-scan (9 findings SAST, 24 vulnerabilidades SCA e 7 alertas DAST zerados
na versão corrigida)."

**EN:** "Hands-on AppSec project: built a SAST/SCA/DAST pipeline (Semgrep
with custom rules, pip-audit/Dependabot, OWASP ZAP in GitHub Actions)
against an intentionally vulnerable web app, triaged the findings —
including a false positive — and verified remediation by re-scanning
(9 SAST findings, 24 SCA vulnerabilities and 7 DAST alerts reduced to
zero in the fixed version)."

Isso é experiência de **projeto/laboratório**, não experiência corporativa
com SAST/DAST/SCA em produção — e é exatamente assim que deve ser contado.

## Estrutura

```
app.py / app_secure.py     app vulnerável e corrigido (stdlib, localhost)
dast_check.py              DAST leve reproduzível sem Java
.semgrep/lab-rules.yml     regras Semgrep próprias (segredo + XSS taint)
requirements*.txt          dependências vulneráveis e corrigidas (SCA)
.github/workflows/         sast.yml · sca.yml · dast.yml · codeql.yml
.github/dependabot.yml     atualizações semanais pip + actions
reports/                   relatórios brutos datados + respostas capturadas
tests/smoke_test.py        8 checks antes/depois
demo.html                  página interativa do lab (offline/GitHub Pages)
```

## Licença

MIT — ver [LICENSE](LICENSE). Feito por Rafael Andrade Silva como projeto
de estudo de AppSec.
