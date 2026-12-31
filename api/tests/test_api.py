from unittest.mock import AsyncMock

from fastapi.testclient import TestClient

from app.main import app, supervisor_client
from app.supervisor_client import (
    SupervisorProtocolError,
    SupervisorUnavailableError,
)


client = TestClient(app)


def test_health_check():
    response = client.get("/health")

    assert response.status_code == 200

    assert response.json() == {
        "status": "healthy",
        "service": "bytefence-api",
        "execution_enabled": False,
    }


def test_readiness_check(monkeypatch):
    monkeypatch.setattr(
        supervisor_client,
        "health",
        AsyncMock(
            return_value={
                "status": "healthy",
                "execution_enabled": False,
            }
        ),
    )

    response = client.get("/ready")

    assert response.status_code == 200

    assert response.json() == {
        "status": "ready",
        "service": "bytefence-api",
        "supervisor": "healthy",
        "execution_enabled": False,
    }


def test_readiness_fails_when_supervisor_is_unavailable(monkeypatch):
    monkeypatch.setattr(
        supervisor_client,
        "health",
        AsyncMock(
            side_effect=SupervisorUnavailableError(
                "Supervisor unavailable"
            )
        ),
    )

    response = client.get("/ready")

    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "SUPERVISOR_UNAVAILABLE"


def test_execution_is_disabled(monkeypatch):
    monkeypatch.setattr(
        supervisor_client,
        "request",
        AsyncMock(
            return_value={
                "version": 1,
                "request_id": "test-request",
                "ok": False,
                "error": {
                    "code": "SANDBOX_BACKEND_NOT_READY",
                    "message": (
                        "Code execution is disabled until the isolated "
                        "execution backend is available."
                    ),
                },
            }
        ),
    )

    response = client.post(
        "/v1/execute",
        json={
            "language": "python",
            "code": "print('Hello ByteFence')",
        },
    )

    assert response.status_code == 503

    assert response.json()["detail"]["code"] == (
        "SANDBOX_BACKEND_NOT_READY"
    )


def test_execution_fails_when_supervisor_is_unavailable(monkeypatch):
    monkeypatch.setattr(
        supervisor_client,
        "request",
        AsyncMock(
            side_effect=SupervisorUnavailableError(
                "Supervisor unavailable"
            )
        ),
    )

    response = client.post(
        "/v1/execute",
        json={
            "language": "python",
            "code": "print('Hello ByteFence')",
        },
    )

    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "SUPERVISOR_UNAVAILABLE"


def test_supervisor_protocol_error_returns_502(monkeypatch):
    monkeypatch.setattr(
        supervisor_client,
        "request",
        AsyncMock(
            side_effect=SupervisorProtocolError(
                "Invalid supervisor response"
            )
        ),
    )

    response = client.post(
        "/v1/execute",
        json={
            "language": "python",
            "code": "print('Hello ByteFence')",
        },
    )

    assert response.status_code == 502
    assert response.json()["detail"]["code"] == "SUPERVISOR_PROTOCOL_ERROR"


def test_unsupported_language_is_rejected():
    response = client.post(
        "/v1/execute",
        json={
            "language": "bash",
            "code": "echo hello",
        },
    )

    assert response.status_code == 422


def test_whitespace_code_is_rejected():
    response = client.post(
        "/v1/execute",
        json={
            "language": "python",
            "code": "   \n   ",
        },
    )

    assert response.status_code == 422


def test_unexpected_fields_are_rejected():
    response = client.post(
        "/v1/execute",
        json={
            "language": "python",
            "code": "print('hello')",
            "unexpected_field": "not_allowed",
        },
    )

    assert response.status_code == 422