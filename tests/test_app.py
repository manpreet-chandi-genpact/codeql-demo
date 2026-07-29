"""
Tests for the demo Flask app.

The point here is not to exhaustively test an intentionally-vulnerable app —
it is to give Codecov real, non-trivial coverage to report so the coverage
surface of the golden-path gate can be demonstrated end-to-end. The DB-backed
endpoints get a throwaway SQLite fixture; the shell/subprocess sinks are
stubbed so tests stay hermetic and don't actually shell out.
"""

import sqlite3

import pytest

import app as demo


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "users.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE users (name TEXT)")
    conn.execute("INSERT INTO users (name) VALUES ('alice')")
    conn.commit()
    conn.close()

    monkeypatch.setattr(demo, "get_db", lambda: sqlite3.connect(db_path))
    demo.app.config.update(TESTING=True)
    return demo.app.test_client()


def test_lookup_user_returns_match(client):
    resp = client.get("/user?username=alice")
    assert resp.status_code == 200
    assert b"alice" in resp.data


def test_lookup_user_safe_returns_match(client):
    resp = client.get("/user_safe?username=alice")
    assert resp.status_code == 200
    assert b"alice" in resp.data


def test_ping_invokes_system(client, monkeypatch):
    calls = []
    monkeypatch.setattr(demo.os, "system", lambda cmd: calls.append(cmd) or 0)
    resp = client.get("/ping?host=example.com")
    assert resp.status_code == 200
    assert calls == ["ping -c 1 example.com"]


def test_run_invokes_popen(client, monkeypatch):
    calls = []

    class DummyPopen:
        def __init__(self, cmd, shell=False):
            calls.append((cmd, shell))

    monkeypatch.setattr(demo.subprocess, "Popen", DummyPopen)
    resp = client.get("/run?tool=ls")
    assert resp.status_code == 200
    assert calls == [("ls", True)]
