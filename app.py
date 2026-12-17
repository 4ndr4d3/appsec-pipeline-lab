#!/usr/bin/env python3
"""
AppSec Pipeline Lab - versao INTENCIONALMENTE VULNERAVEL.

ATENCAO: codigo de laboratorio, para rodar SOMENTE em localhost.
Nunca exponha esta versao na internet. As vulnerabilidades abaixo sao
plantadas de proposito para serem encontradas por SAST/DAST/SCA:

  1. SQL Injection        (CWE-89)  em /user?id= e /login
  2. Reflected XSS        (CWE-79)  em /search?q=
  3. Segredo hardcoded    (CWE-798) FAKE_API_KEY abaixo (valor falso)
  4. Sem security headers (CWE-693) nenhuma resposta envia CSP/X-Frame-Options/etc.
  5. Dependencias velhas  (CWE-1104) ver requirements.txt (analise SCA)

A versao corrigida esta em app_secure.py.
"""
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

# VULN 3 (CWE-798): segredo hardcoded. Valor 100% falso, so para o lab.
FAKE_API_KEY = "sk-lab-FAKE-0000-nao-e-uma-chave-real-1234567890"
ADMIN_PASSWORD = "admin123-fake-lab-only"


def init_db():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?, ?, ?)",
        [(1, "alice", "user"), (2, "bob", "user"), (3, "admin", "admin")],
    )
    conn.commit()
    return conn


DB = init_db()


class Handler(BaseHTTPRequestHandler):
    def _send(self, body, status=200, content_type="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        # VULN 4 (CWE-693): nenhum security header e enviado de proposito.
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path == "/":
            self._send(
                "<h1>AppSec Pipeline Lab (vulneravel)</h1>"
                "<p>Endpoints: /search?q=teste | /user?id=1 | /login</p>"
            )
        elif parsed.path == "/search":
            q = params.get("q", [""])[0]
            # VULN 2 (CWE-79): entrada refletida sem escape -> XSS refletido.
            self._send(f"<h1>Resultados para: {q}</h1><p>Nenhum resultado.</p>")
        elif parsed.path == "/user":
            uid = params.get("id", ["1"])[0]
            # VULN 1 (CWE-89): concatenacao direta na query -> SQL Injection.
            query = f"SELECT id, name, role FROM users WHERE id = {uid}"
            try:
                rows = DB.execute(query).fetchall()
                self._send(f"<pre>{rows}</pre>")
            except Exception as exc:  # erro de SQL vazado na resposta (lab)
                self._send(f"<pre>SQL error: {exc}</pre>", status=500)
        elif parsed.path == "/login":
            self._send(
                '<form method="POST" action="/login">'
                '<input name="username"><input name="password" type="password">'
                '<button>Entrar</button></form>'
            )
        else:
            self._send("<h1>404</h1>", status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode()
        params = parse_qs(body)
        if urlparse(self.path).path == "/login":
            username = params.get("username", [""])[0]
            password = params.get("password", [""])[0]
            # VULN 1 (CWE-89) de novo: bypass classico com ' OR '1'='1
            query = (
                "SELECT name FROM users WHERE name = '%s' AND role = '%s'"
                % (username, password)
            )
            try:
                row = DB.execute(query).fetchone()
            except Exception as exc:
                self._send(f"<pre>SQL error: {exc}</pre>", status=500)
                return
            if row:
                self._send(f"<h1>Bem-vindo, {row[0]}</h1>")
            else:
                self._send("<h1>Credenciais invalidas</h1>", status=401)
        else:
            self._send("<h1>404</h1>", status=404)

    def log_message(self, *args):  # silencia o log padrao
        pass


if __name__ == "__main__":
    # Bind SOMENTE em localhost: laboratorio, nunca expor.
    HTTPServer(("127.0.0.1", 5000), Handler).serve_forever()
