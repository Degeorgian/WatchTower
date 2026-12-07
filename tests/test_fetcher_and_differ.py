from __future__ import annotations

import socket
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
import respx

from watchtower.config import settings
from watchtower.services.differ import compute_unified_diff, extract_and_normalize
from watchtower.services.exceptions import (
    FetchError,
    ResponseTooLargeError,
    SelectorNotFoundError,
    UnsafeURLError,
)
from watchtower.services.fetcher import USER_AGENT, fetch_page
from watchtower.services.ssrf import validate_url_safe


def _fake_getaddrinfo_factory(host_map: dict[str, list[str]]) -> Any:
    def _fake_getaddrinfo(
        host: str,
        port: int | str | None,
        *_args: Any,
        **_kwargs: Any,
    ) -> list[tuple[int, int, int, str, tuple[str, int] | tuple[str, int, int, int]]]:
        ips = host_map.get(host)
        if ips is None:
            raise socket.gaierror(f"Could not resolve {host}")
        port_int = int(port) if port is not None else 80
        results: list[tuple[int, int, int, str, tuple[str, int] | tuple[str, int, int, int]]] = []
        for ip in ips:
            if ":" in ip:
                results.append(
                    (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port_int, 0, 0))
                )
            else:
                results.append(
                    (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port_int))
                )
        return results

    return _fake_getaddrinfo


@pytest.mark.parametrize(
    ("url", "resolved_ips"),
    [
        ("http://127.0.0.1/admin", {"127.0.0.1": ["127.0.0.1"]}),
        ("http://169.254.169.254/latest/meta-data/", {"169.254.169.254": ["169.254.169.254"]}),
        ("http://10.0.0.1/internal", {"10.0.0.1": ["10.0.0.1"]}),
        ("http://[::1]/local", {"::1": ["::1"]}),
        ("http://rebind.example.com/", {"rebind.example.com": ["93.184.216.34", "10.0.0.1"]}),
        ("http://mapped.example.com/", {"mapped.example.com": ["::ffff:169.254.169.254"]}),
    ],
)
async def test_validate_url_safe_blocks_disallowed_ips(
    monkeypatch: pytest.MonkeyPatch,
    url: str,
    resolved_ips: dict[str, list[str]],
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_factory(resolved_ips))
    with pytest.raises(UnsafeURLError):
        await validate_url_safe(url, allow_local=False)


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://example.com/file.txt",
        "javascript:alert(1)",
        "http://",
        "https:///no-host",
    ],
)
async def test_validate_url_safe_blocks_invalid_schemes_and_empty_host(bad_url: str) -> None:
    with pytest.raises(UnsafeURLError):
        await validate_url_safe(bad_url)


async def test_validate_url_safe_raises_on_dns_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_factory({}))
    with pytest.raises(UnsafeURLError):
        await validate_url_safe("https://nonexistent.invalid/page")


async def test_validate_url_safe_allow_local_only_permits_loopback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_getaddrinfo_factory(
            {
                "127.0.0.1": ["127.0.0.1"],
                "::1": ["::1"],
                "169.254.169.254": ["169.254.169.254"],
                "10.0.0.1": ["10.0.0.1"],
            }
        ),
    )

    # Loopback is permitted when allow_local=True, blocked when allow_local=False
    await validate_url_safe("http://127.0.0.1:8080/webhook", allow_local=True)
    await validate_url_safe("http://[::1]:8080/webhook", allow_local=True)

    with pytest.raises(UnsafeURLError):
        await validate_url_safe("http://127.0.0.1:8080/webhook", allow_local=False)

    # Private / link-local metadata IPs stay blocked even when allow_local=True
    with pytest.raises(UnsafeURLError):
        await validate_url_safe("http://169.254.169.254/latest/meta-data/", allow_local=True)
    with pytest.raises(UnsafeURLError):
        await validate_url_safe("http://10.0.0.1/secret", allow_local=True)


async def test_fetch_page_blocks_redirect_to_metadata_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_getaddrinfo_factory(
            {
                "public.example.com": ["93.184.216.34"],
                "169.254.169.254": ["169.254.169.254"],
            }
        ),
    )

    with respx.mock(assert_all_called=False) as mock_router:
        mock_router.get("https://public.example.com/start").mock(
            return_value=httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        )
        metadata_route = mock_router.get("http://169.254.169.254/latest/meta-data/").mock(
            return_value=httpx.Response(200, text="secret-credentials")
        )

        with pytest.raises(UnsafeURLError):
            await fetch_page("https://public.example.com/start")

        assert not metadata_route.called


async def test_fetch_page_follows_safe_redirects_and_limits_hops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_getaddrinfo_factory({"example.com": ["93.184.216.34"]}),
    )

    with respx.mock as mock_router:
        mock_router.get("https://example.com/old").mock(
            return_value=httpx.Response(301, headers={"Location": "/new"})
        )
        mock_router.get("https://example.com/new").mock(
            return_value=httpx.Response(
                200,
                text="<html><body><p>Moved here</p></body></html>",
                headers={"ETag": '"v2"', "Content-Type": "text/html; charset=utf-8"},
            )
        )

        result = await fetch_page("https://example.com/old")
        assert result.status_code == 200
        assert result.not_modified is False
        assert result.final_url == "https://example.com/new"
        assert result.etag == '"v2"'
        assert result.body is not None
        assert "Moved here" in result.body

    # Exceeding 5 hops raises FetchError
    with respx.mock as mock_router:
        for i in range(6):
            mock_router.get(f"https://example.com/hop-{i}").mock(
                return_value=httpx.Response(302, headers={"Location": f"/hop-{i + 1}"})
            )

        with pytest.raises(FetchError, match="Too many redirects"):
            await fetch_page("https://example.com/hop-0")


async def test_fetch_page_conditional_304_not_modified(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_getaddrinfo_factory({"example.com": ["93.184.216.34"]}),
    )

    with respx.mock as mock_router:
        route = mock_router.get("https://example.com/pricing").mock(
            return_value=httpx.Response(304, headers={"ETag": '"abc123"'})
        )

        result = await fetch_page(
            "https://example.com/pricing",
            etag='"abc123"',
            last_modified="Mon, 07 Dec 2026 10:00:00 GMT",
        )

        assert result.not_modified is True
        assert result.status_code == 304
        assert result.body is None
        assert result.etag == '"abc123"'
        assert result.last_modified == "Mon, 07 Dec 2026 10:00:00 GMT"

        sent_request = route.calls.last.request
        assert sent_request.headers["user-agent"] == USER_AGENT
        assert sent_request.headers["if-none-match"] == '"abc123"'
        assert sent_request.headers["if-modified-since"] == "Mon, 07 Dec 2026 10:00:00 GMT"


async def test_fetch_page_aborts_streaming_response_when_too_large(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_getaddrinfo_factory({"example.com": ["93.184.216.34"]}),
    )
    monkeypatch.setattr(settings, "max_response_bytes", 100)

    chunks_yielded = 0

    class _OversizedStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            nonlocal chunks_yielded
            for _ in range(10):
                chunks_yielded += 1
                yield b"a" * 40

        async def aclose(self) -> None:
            return None

    with respx.mock as mock_router:
        mock_router.get("https://example.com/huge").mock(
            return_value=httpx.Response(200, stream=_OversizedStream())
        )

        with pytest.raises(ResponseTooLargeError):
            await fetch_page("https://example.com/huge")

    # 3 chunks * 40 bytes = 120 > 100, so stream aborted immediately on chunk 3 (not 10)
    assert chunks_yielded == 3


def test_differ_selector_extraction_and_missing_or_invalid_selector() -> None:
    html = """
    <html>
      <body>
        <header>Nav Menu</header>
        <main>
          <div class="price">  $49.00  <span>/ month</span></div>
          <div class="price">Enterprise   Plan</div>
        </main>
      </body>
    </html>
    """
    text, content_hash = extract_and_normalize(html, css_selector=".price")
    assert text == "$49.00\n/ month\nEnterprise Plan"
    assert len(content_hash) == 64

    with pytest.raises(SelectorNotFoundError):
        extract_and_normalize(html, css_selector=".does-not-exist")

    with pytest.raises(SelectorNotFoundError):
        extract_and_normalize(html, css_selector="[[invalid-selector")


def test_differ_ignores_noisy_tags_and_whitespace_only_mutations() -> None:
    html_v1 = """
    <html>
      <head>
        <style>.hero { color: red; }</style>
        <script>window.__NONCE__ = "111";</script>
      </head>
      <body>
        <noscript>Enable JS</noscript>
        <iframe src="https://ads.example.com">Ad content</iframe>
        <svg><text>Icon</text></svg>
        <template><p>Hidden template</p></template>
        <article>
          <h1>Watchtower   Pricing</h1>
          <p>Pro plan:   $19/mo</p>
        </article>
      </body>
    </html>
    """
    html_v2 = """
    <html>
      <head>
        <style>.hero { color: blue; font-size: 20px; }</style>
        <script>window.__NONCE__ = "999-different";</script>
      </head>
      <body>
        <script>console.log("tracking v2")</script>
        <svg><title>New SVG</title></svg>
        <article>
          <h1>   Watchtower\t\tPricing   </h1>


          <p>   Pro    plan:\t$19/mo   </p>
        </article>
      </body>
    </html>
    """

    text_1, hash_1 = extract_and_normalize(html_v1)
    text_2, hash_2 = extract_and_normalize(html_v2)

    assert text_1 == "Watchtower Pricing\nPro plan: $19/mo"
    assert text_2 == text_1
    assert hash_2 == hash_1
    assert compute_unified_diff(text_1, text_2) == ""

    # Fragment without <body> falls back to root cleanly
    frag_text, _ = extract_and_normalize("<p>Fragment   only</p><script>bad()</script>")
    assert frag_text == "Fragment only"


def test_differ_generates_unified_diff_on_real_content_change() -> None:
    old_html = "<html><body><h1>Status</h1><p>All systems operational</p></body></html>"
    new_html = "<html><body><h1>Status</h1><p>Degraded database performance</p></body></html>"

    old_text, old_hash = extract_and_normalize(old_html)
    new_text, new_hash = extract_and_normalize(new_html)

    assert old_hash != new_hash
    diff = compute_unified_diff(old_text, new_text)
    assert "--- previous" in diff
    assert "+++ current" in diff
    assert "-All systems operational" in diff
    assert "+Degraded database performance" in diff
