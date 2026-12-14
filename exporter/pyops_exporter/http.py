"""Thin read-only HTTP client with timeouts, limited retries (GET only) and sane errors."""
from __future__ import annotations

import logging
from typing import Any, Optional, Union

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

log = logging.getLogger(__name__)


class ApiError(Exception):
    """Raised for HTTP errors / unexpected API responses. Never contains credentials."""

    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


def _truncate(text: str, n: int = 300) -> str:
    text = (text or "").replace("\n", " ").strip()
    return text if len(text) <= n else text[:n] + "..."


class Client:
    def __init__(
        self,
        base_url: str,
        verify: Union[bool, str] = False,
        timeout: float = 20.0,
        headers: Optional[dict] = None,
        retries: int = 2,
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = verify
        if headers:
            self.session.headers.update(headers)
        retry = Retry(
            total=retries,
            backoff_factor=0.5,
            status_forcelist=(502, 503, 504),
            allowed_methods=frozenset(["GET", "HEAD"]),  # never auto-retry POST
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)
        if verify is False:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return self.base_url + "/" + path.lstrip("/")

    def request(self, method: str, path: str, **kw: Any):
        kw.setdefault("timeout", self.timeout)
        url = self.url(path)
        try:
            resp = self.session.request(method, url, **kw)
        except requests.exceptions.SSLError as e:
            raise ApiError(f"TLS error talking to {self.base_url} (set the *_VERIFY_SSL option?): {_truncate(str(e))}")
        except requests.exceptions.ConnectTimeout:
            raise ApiError(f"connect timeout to {self.base_url}")
        except requests.exceptions.ReadTimeout:
            raise ApiError(f"read timeout from {self.base_url}")
        except requests.exceptions.RequestException as e:
            raise ApiError(f"request to {self.base_url} failed: {_truncate(str(e))}")
        if resp.status_code >= 400:
            raise ApiError(
                f"HTTP {resp.status_code} from {method} {path}: {_truncate(resp.text)}",
                status_code=resp.status_code,
            )
        return resp

    def get_json(self, path: str, **kw: Any) -> Any:
        resp = self.request("GET", path, **kw)
        try:
            return resp.json()
        except ValueError:
            raise ApiError(f"non-JSON response from GET {path}: {_truncate(resp.text)}")

    def post_json(self, path: str, **kw: Any) -> Any:
        resp = self.request("POST", path, **kw)
        try:
            return resp.json()
        except ValueError:
            raise ApiError(f"non-JSON response from POST {path}: {_truncate(resp.text)}")
