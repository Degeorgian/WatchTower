from __future__ import annotations

import httpx

from watchtower.main import app


async def test_dashboard_root_and_static_js_served() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        root_resp = await client.get("/")
        js_resp = await client.get("/static/app.js")

    assert root_resp.status_code == 200
    assert root_resp.headers["content-type"].startswith("text/html")
    assert "/static/app.js" in root_resp.text
    assert "x-html" not in root_resp.text
    assert "innerHTML" not in root_resp.text

    assert js_resp.status_code == 200
    assert "watchtowerApp" in js_resp.text
    assert "innerHTML" not in js_resp.text

    assert "/" not in app.openapi()["paths"]
