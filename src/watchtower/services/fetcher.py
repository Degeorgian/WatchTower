from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin

import httpx

from watchtower.config import settings
from watchtower.services.exceptions import FetchError, ResponseTooLargeError
from watchtower.services.ssrf import validate_url_safe

MAX_REDIRECTS = 5
USER_AGENT = "WatchtowerBot/1.0"
FETCH_TIMEOUT = httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0)
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True, slots=True)
class FetchResult:
    status_code: int
    final_url: str
    not_modified: bool = False
    body: str | None = None
    etag: str | None = None
    last_modified: str | None = None
    content_type: str | None = None


async def fetch_page(
    url: str,
    etag: str | None = None,
    last_modified: str | None = None,
) -> FetchResult:
    headers: dict[str, str] = {"User-Agent": USER_AGENT}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified

    max_bytes = settings.max_response_bytes
    current_url = url

    async with httpx.AsyncClient(timeout=FETCH_TIMEOUT, follow_redirects=False) as client:
        for hop in range(MAX_REDIRECTS + 1):
            await validate_url_safe(current_url, allow_local=False)

            try:
                async with client.stream("GET", current_url, headers=headers) as response:
                    status_code = response.status_code

                    if status_code in REDIRECT_STATUS_CODES:
                        location = response.headers.get("location")
                        if not location:
                            raise FetchError(
                                f"Redirect response ({status_code}) missing Location header",
                                status_code=status_code,
                            )
                        if hop >= MAX_REDIRECTS:
                            raise FetchError(
                                f"Too many redirects (exceeded {MAX_REDIRECTS} hops)",
                                status_code=status_code,
                            )
                        current_url = urljoin(current_url, location)
                        continue

                    if status_code == 304:
                        return FetchResult(
                            status_code=304,
                            final_url=current_url,
                            not_modified=True,
                            body=None,
                            etag=response.headers.get("etag") or etag,
                            last_modified=response.headers.get("last-modified") or last_modified,
                            content_type=response.headers.get("content-type"),
                        )

                    if status_code >= 400:
                        raise FetchError(
                            f"HTTP error {status_code} while fetching {current_url}",
                            status_code=status_code,
                        )

                    content_length_header = response.headers.get("content-length")
                    if content_length_header is not None:
                        try:
                            declared_length = int(content_length_header)
                        except ValueError:
                            declared_length = None
                        if declared_length is not None and declared_length > max_bytes:
                            raise ResponseTooLargeError(
                                f"Response Content-Length ({declared_length} bytes) exceeds "
                                f"limit of {max_bytes} bytes",
                                status_code=status_code,
                            )

                    chunks: list[bytes] = []
                    bytes_read = 0
                    async for chunk in response.aiter_bytes():
                        bytes_read += len(chunk)
                        if bytes_read > max_bytes:
                            raise ResponseTooLargeError(
                                f"Response body exceeded limit of {max_bytes} bytes",
                                status_code=status_code,
                            )
                        chunks.append(chunk)

                    raw_bytes = b"".join(chunks)
                    encoding = response.encoding or "utf-8"
                    body_text = raw_bytes.decode(encoding, errors="replace")

                    return FetchResult(
                        status_code=status_code,
                        final_url=current_url,
                        not_modified=False,
                        body=body_text,
                        etag=response.headers.get("etag"),
                        last_modified=response.headers.get("last-modified"),
                        content_type=response.headers.get("content-type"),
                    )
            except httpx.HTTPError as exc:
                raise FetchError(f"HTTP request failed for {current_url}: {exc}") from exc

    raise FetchError(f"Too many redirects (exceeded {MAX_REDIRECTS} hops)")
