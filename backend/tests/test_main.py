from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


def test_health_check_mocked():
    mock_conn = MagicMock()
    with patch("main.get_db_connection", return_value=mock_conn):
        res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok", "database": "connected"}


def test_register_rejects_invalid_role():
    res = client.post(
        "/auth/register",
        json={
            "store_id": 1,
            "username": "tester",
            "password": "password123",
            "role": "AdminPalsu",
        },
    )
    assert res.status_code == 400


def test_protected_endpoint_requires_token():
    res = client.get("/invoices")
    assert res.status_code == 401
