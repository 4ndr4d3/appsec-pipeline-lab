#!/usr/bin/env python3
"""
AppSec Pipeline Lab - versao CORRIGIDA (remediacao de app.py).

Correcoes aplicadas, uma para cada vulnerabilidade plantada:
  1. SQL Injection  -> queries parametrizadas (?) em /user e /login
  2. Reflected XSS  -> html.escape() em toda saida refletida
  3. Segredo no codigo -> lido de variavel de ambiente (LAB_API_KEY)
  4. Security headers -> CSP, X-Content-Type-Options, X-Frame-Options,
                         Referrer-Policy em todas as respostas
  5. Dependencias   -> ver requirements-secure.txt (versoes atualizadas)

Rodar: python3 app_secure.py  (localhost:5001)
"""
import html
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

# CORRECAO 3: segredo fora do codigo, via ambiente. Sem valor padrao real.
API_KEY = os.environ.get("LAB_API_KEY", "")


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

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class Handler(BaseHTTPRequestHandler):
    def _send(self, body, status=200, content_type="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        # CORRECAO 4: security headers em toda resposta.
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path == "/":
            self._send(
                "<h1>AppSec Pipeline Lab (corrigido)</h1>"
                "<p>Endpoints: /search?q=teste | /user?id=1 | /login</p>"
            )
        elif parsed.path == "/search":
            q = params.get("q", [""])[0]
            # CORRECAO 2: escape da entrada antes de refletir.
            self._send(
                f"<h1>Resultados para: {html.escape(q)}</h1><p>Nenhum resultado.</p>"
            )
        elif parsed.path == "/user":
            uid = params.get("id", ["1"])[0]
            # CORRECAO 1: query parametrizada; entrada nunca vira SQL.
            rows = DB.execute(
                "SELECT id, name, role FROM users WHERE id = ?", (uid,)
            ).fetchall()
            self._send(f"<pre>{html.escape(repr(rows))}</pre>")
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
            # CORRECAO 1: parametrizado; ' OR '1'='1 vira texto comum.
            row = DB.execute(
                "SELECT name FROM users WHERE name = ? AND role = ?",
                (username, password),
            ).fetchone()
            if row:
                self._send(f"<h1>Bem-vindo, {html.escape(row[0])}</h1>")
            else:
                self._send("<h1>Credenciais invalidas</h1>", status=401)
        else:
            self._send("<h1>404</h1>", status=404)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 5001), Handler).serve_forever()
