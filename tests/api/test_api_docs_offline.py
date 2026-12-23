"""Tests for offline Swagger UI and static assets (Phase APP-5.7.1 / Docs Offline Fix)."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_openapi_schema_endpoint(client: TestClient) -> None:
    """GET /api/v1/openapi.json returns 200 and valid OpenAPI schema."""
    resp = client.get("/api/v1/openapi.json")
    assert resp.status_code == 200
    data = resp.json()
    assert "openapi" in data
    assert "paths" in data
    assert "info" in data
    assert data["info"]["title"] == "Grounded CTI Detection Engineering Demonstrator"


def test_swagger_ui_html_offline(client: TestClient) -> None:
    """GET /docs returns 200 with local static asset URLs and zero external CDN references."""
    resp = client.get("/docs")
    assert resp.status_code == 200
    html = resp.text

    # Title check
    assert "Grounded CTI Detection Engineering Demonstrator - API Docs" in html

    # Local asset links check
    assert 'href="/static/swagger-ui.css"' in html
    assert 'src="/static/swagger-ui-bundle.js"' in html
    assert 'href="/static/favicon.png"' in html
    assert "url: '/api/v1/openapi.json'" in html

    # Strict zero external CDN references check
    assert "cdn.jsdelivr.net" not in html
    assert "fastapi.tiangolo.com" not in html
    assert "fonts.googleapis.com" not in html


def test_swagger_static_assets_served(client: TestClient) -> None:
    """Static assets under /static are served locally with HTTP 200."""
    resp_js = client.get("/static/swagger-ui-bundle.js")
    assert resp_js.status_code == 200
    assert len(resp_js.content) > 1000000  # ~1.6MB bundle
    assert "SwaggerUI" in resp_js.text or "swagger" in resp_js.text.lower()

    resp_css = client.get("/static/swagger-ui.css")
    assert resp_css.status_code == 200
    assert len(resp_css.content) > 100000  # ~180KB CSS
    assert ".swagger-ui" in resp_css.text

    resp_fav = client.get("/static/favicon.png")
    assert resp_fav.status_code == 200
    assert len(resp_fav.content) > 1000


def test_redoc_disabled(client: TestClient) -> None:
    """GET /redoc returns 404 because ReDoc is disabled to avoid CDN dependencies."""
    resp = client.get("/redoc")
    assert resp.status_code == 404

