#!/usr/bin/env python3
"""Smoke test: sobe app.py e app_secure.py e compara o comportamento.
Uso: python3 tests/smoke_test.py"""
import subprocess, sys, time, urllib.request, urllib.parse

def get(port, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
        return r.status, dict(r.headers), r.read().decode()

def post(port, path, data):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}",
        data=urllib.parse.urlencode(data).encode(), method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

procs = [subprocess.Popen([sys.executable, "app.py"]),
         subprocess.Popen([sys.executable, "app_secure.py"])]
try:
    time.sleep(1.5)
    checks = []
    _, h, body = get(5000, "/search?q=<script>alert(1)</script>")
    checks.append(("vuln: XSS refletido sem escape", "<script>alert(1)</script>" in body))
    checks.append(("vuln: sem CSP", "Content-Security-Policy" not in h))
    _, _, body = get(5000, "/user?id=1%20OR%201=1")
    checks.append(("vuln: SQLi retorna todos", "admin" in body and "alice" in body))
    status, _ = post(5000, "/login", {"username": "' OR 1=1 --", "password": "x"})
    checks.append(("vuln: login bypass SQLi", status == 200))

    _, h, body = get(5001, "/search?q=<script>alert(1)</script>")
    checks.append(("secure: XSS escapado", "<script>alert(1)</script>" not in body and "&lt;script&gt;" in body))
    checks.append(("secure: CSP presente", "Content-Security-Policy" in h))
    _, _, body = get(5001, "/user?id=1%20OR%201=1")
    checks.append(("secure: SQLi bloqueado", "admin" not in body))
    status, _ = post(5001, "/login", {"username": "' OR 1=1 --", "password": "x"})
    checks.append(("secure: login bypass bloqueado", status == 401))

    failed = 0
    for name, ok in checks:
        print(("OK  " if ok else "FAIL"), name)
        failed += 0 if ok else 1
    print(f"\n{len(checks)-failed}/{len(checks)} checks passaram")
    sys.exit(1 if failed else 0)
finally:
    for p in procs:
        p.terminate()
