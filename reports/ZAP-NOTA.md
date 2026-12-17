# Nota sobre o DAST com OWASP ZAP (16/12/2026)

O ZAP 2.16.1 foi instalado localmente (tarball oficial + Temurin JRE 17) e
executado em modo headless contra o app em `http://127.0.0.1:5000`:

    zap.sh -cmd -quickurl http://127.0.0.1:5000 -quickout zap.html -quickprogress

Na VM onde o lab foi montado, a conexao do processo Java foi interceptada
pela politica de rede do ambiente ("Other TCP connections is turned off"),
entao o ZAP nao alcancou o alvo local e o relatorio saiu vazio. Esse
relatorio vazio foi descartado para nao parecer um scan limpo.

O DAST de verdade roda de duas formas reproduziveis:
1. CI: `.github/workflows/dast.yml` (ZAP Baseline oficial contra o app
   subido no runner do GitHub Actions).
2. Local: `python3 dast_check.py` (check leve de headers/XSS/SQLi,
   relatorios em `dast-check-2026-12-16.json` e
   `dast-check-secure-2026-12-16.json`).

Na maquina do Rafael (Ubuntu, sem essa politica de rede), o comando do
ZAP acima funciona direto com Java 17+ instalado.
