"""
Intentionally vulnerable Flask app for demonstrating GitHub CodeQL.

Each vulnerable endpoint plants a taint flow from an untrusted HTTP source
to a dangerous sink. One flow deliberately crosses a function boundary to
showcase CodeQL's interprocedural dataflow / taint tracking — the capability
that distinguishes it from pattern-matching linters.

DO NOT deploy this. It exists only so CodeQL has something to find.
"""

import os
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)


def get_db():
    return sqlite3.connect("users.db")


def build_user_query(username):
    # The taint arrives here from the caller and is concatenated into SQL.
    # CodeQL follows the value across this function boundary.
    return "SELECT * FROM users WHERE name = '%s'" % username


@app.route("/user")
def lookup_user():
    # SOURCE: untrusted input from the HTTP request.
    username = request.args.get("username", "")
    query = build_user_query(username)  # taint crosses a function boundary
    cur = get_db().cursor()
    cur.execute(query)  # SINK: SQL injection (CWE-089)
    return str(cur.fetchall())


@app.route("/ping")
def ping():
    # SOURCE: untrusted input.
    host = request.args.get("host", "127.0.0.1")
    cmd = "ping -c 1 " + host
    os.system(cmd)  # SINK: OS command injection (CWE-078)
    return "pinged %s" % host


@app.route("/run")
def run_tool():
    # SOURCE: untrusted input reaching a shell via subprocess.
    tool = request.args.get("tool", "echo")
    subprocess.Popen(tool, shell=True)  # SINK: command injection (CWE-078)
    return "ran %s" % tool


@app.route("/download")
def download():
    # SOURCE: untrusted filename from the request. Flows unchecked into a file
    # path, letting a caller escape the intended directory ("../../etc/passwd").
    name = request.args.get("file", "readme.txt")
    path = os.path.join("/var/data", name)
    with open(path) as f:  # SINK: path traversal (CWE-022)
        return f.read()


@app.route("/user_safe")
def lookup_user_safe():
    # Contrast case: parameterized query. CodeQL should NOT flag this,
    # demonstrating it reasons about the flow rather than keyword-matching.
    username = request.args.get("username", "")
    cur = get_db().cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (username,))  # safe
    return str(cur.fetchall())


if __name__ == "__main__":
    app.run()
