import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from db import connect, init_db  # noqa: E402
from demo_data import load_demo  # noqa: E402

TODAY = "2026-12-19"


@pytest.fixture()
def db_path(tmp_path):
    path = str(tmp_path / "test.db")
    init_db(path)
    return path


@pytest.fixture()
def conn(db_path):
    connection = connect(db_path)
    yield connection
    connection.close()


@pytest.fixture()
def demo_conn(conn):
    load_demo(conn, today=TODAY)
    return conn


@pytest.fixture()
def client(db_path):
    from app import create_app
    app = create_app(db_path)
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture()
def demo_client(client):
    client.post("/demo")
    return client
