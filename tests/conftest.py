import sqlite3

import pytest

from app import create_app

PASSWORD = "correct-horse-battery-9"


@pytest.fixture
def app(tmp_path):
    return create_app(TESTING=True, DATABASE=str(tmp_path / "test.db"), LOG_FILE=str(tmp_path / "access.log"))


@pytest.fixture
def client(app):
    return app.test_client()


class World:
    """Helpers to create users, give them money and change roles, straight in the database."""

    def __init__(self, app, client):
        self.app, self.client = app, client

    def db(self):
        conn = sqlite3.connect(self.app.config["SL"].DATABASE)
        conn.row_factory = sqlite3.Row
        return conn

    def user(self, name, balance=0, role="customer", phone="+91 98765 43210"):
        r = self.client.post("/auth/register", json={"username": name, "password": PASSWORD, "phone": phone})
        assert r.status_code == 201, r.json
        info = r.json
        with self.db() as c:
            c.execute("UPDATE accounts SET balance_cents = ? WHERE id = ?", (balance, info["account_id"]))
            c.execute("UPDATE users SET role = ? WHERE id = ?", (role, info["user_id"]))
        tok = self.client.post("/auth/login", json={"username": name, "password": PASSWORD}).json["token"]
        info["headers"] = {"Authorization": f"Bearer {tok}"}
        info["token"] = tok
        return info

    def balance(self, account_id):
        with self.db() as c:
            return c.execute("SELECT balance_cents FROM accounts WHERE id = ?", (account_id,)).fetchone()[0]


@pytest.fixture
def world(app, client):
    return World(app, client)
