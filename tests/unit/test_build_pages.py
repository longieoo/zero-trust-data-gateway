"""Unit tests for the static GitHub Pages security posture & OpenAPI portal builder."""

import json

from scripts.build_pages import build_site


def test_build_site_generates_portal_and_openapi(tmp_path):
    out = build_site(tmp_path / "site")

    index_path = out / "index.html"
    api_path = out / "api.html"
    openapi_path = out / "openapi.json"
    chart_path = out / "assets/benchmark-latency-rps.png"

    assert index_path.is_file()
    assert api_path.is_file()
    assert openapi_path.is_file()
    assert chart_path.is_file()

    schema = json.loads(openapi_path.read_text(encoding="utf-8"))
    paths = set(schema.get("paths", {}))
    expected_routes = {
        "/health",
        "/auth/login",
        "/auth/logout",
        "/api/v1/catalog",
        "/api/v1/data/{resource}",
        "/api/v1/policy",
        "/api/v1/audit",
        "/api/v1/audit/{request_id}/replay",
        "/api/v1/policies/impact",
        "/api/v1/access-requests",
    }
    assert expected_routes <= paths

    index_html = index_path.read_text(encoding="utf-8")
    for idx in range(1, 13):
        assert f"P{idx:02d}" in index_html
    assert "sha256:" in index_html
    assert "BEGIN PRIVATE KEY" not in index_html
    assert "eyJ" not in index_html
