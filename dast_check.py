#!/usr/bin/env python3
"""
DAST leve (complemento ao OWASP ZAP): sonda o app rodando em localhost
e verifica, de fora para dentro, os mesmos problemas que um scanner
DAST reportaria: security headers ausentes, XSS refletido e SQLi.

Uso:  python3 app.py &  python3 dast_check.py [porta]
Saida: JSON no stdout (alertas com risco, CWE e evidencia).
Isto NAO substitui o ZAP; e um check reproduzivel sem Java/Docker.
"""
import json
import sys
import urllib.parse
import urllib.request

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
BASE = f"http://127.0.0.1:{PORT}"


def fetch(path, data=None):
    req = urllib.request.Request(
        BASE + path,
        data=urllib.parse.urlencode(data).encode() if data else None,
        method="POST" if data else "GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()


alerts = []

# 1. Security headers
_, headers, _ = fetch("/")
for header, cwe in [
    ("Content-Security-Policy", "CWE-693"),
    ("X-Content-Type-Options", "CWE-693"),
    ("X-Frame-Options", "CWE-1021"),
    ("Referrer-Policy", "CWE-200"),
]:
    if header not in headers:
        alerts.append({
            "alert": f"Security header ausente: {header}",
            "risk": "Low", "cwe": cwe, "url": BASE + "/",
            "evidence": f"resposta sem {header}",
        })

# 2. XSS refletido
payload = "<script>alert(1)</script>"
_, _, body = fetch("/search?q=" + urllib.parse.quote(payload))
if payload in body:
    alerts.append({
        "alert": "Cross Site Scripting (Reflected)",
        "risk": "High", "cwe": "CWE-79",
        "url": BASE + "/search?q=" + payload,
        "evidence": "payload refletido sem escape no HTML",
    })

# 3. SQL Injection (boolean-based simples)
_, _, body_all = fetch("/user?id=" + urllib.parse.quote("1 OR 1=1"))
_, _, body_one = fetch("/user?id=1")
if "admin" in body_all and "admin" not in body_one:
    alerts.append({
        "alert": "SQL Injection",
        "risk": "High", "cwe": "CWE-89",
        "url": BASE + "/user?id=1 OR 1=1",
        "evidence": "1 OR 1=1 retornou todos os usuarios (incl. admin)",
    })

# 4. Login bypass via SQLi
status, _, _ = fetch("/login", {"username": "' OR 1=1 --", "password": "x"})
if status == 200:
    alerts.append({
        "alert": "SQL Injection (login bypass)",
        "risk": "High", "cwe": "CWE-89",
        "url": BASE + "/login",
        "evidence": "username \"' OR 1=1 --\" autenticou sem senha valida",
    })

print(json.dumps({"target": BASE, "alerts": alerts}, indent=2, ensure_ascii=False))
