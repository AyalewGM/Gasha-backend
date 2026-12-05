"""Regression for the default FastAPI request/telemetry dependency boundary."""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from gasha.api.main import app as protected_app


def test_default_fastapi_request() -> None:
    app = FastAPI()

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_protected_app_liveness_request() -> None:
    with TestClient(protected_app) as client:
        response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
