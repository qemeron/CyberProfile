"""Shared fixtures. Tests never touch the network or scan real targets."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


class FakeRdata:
    def __init__(self, text: str) -> None:
        self._text = text

    def to_text(self) -> str:
        return self._text


class NXDOMAIN(Exception):
    pass


class NoAnswer(Exception):
    pass


class Timeout(Exception):
    pass


class FakeResolver:
    """Maps (name, rtype) to a list of rdata texts; missing keys raise NXDOMAIN."""

    def __init__(self, table: dict[tuple[str, str], list[str]] | None = None, fail: set | None = None) -> None:
        self.table = table or {}
        self.fail = fail or set()

    def resolve(self, name: str, rtype: str):
        if (name, rtype) in self.fail:
            raise Timeout("timed out")
        if (name, rtype) not in self.table:
            raise NXDOMAIN(name)
        return [FakeRdata(t) for t in self.table[(name, rtype)]]


class FakeResponse:
    def __init__(self, status=200, headers=None, json_data=None, set_cookies=None) -> None:
        from requests.structures import CaseInsensitiveDict

        self.status_code = status
        self.headers = CaseInsensitiveDict(headers or {})
        self._json = json_data
        self.closed = False

        class _Headers:
            def getlist(_self, name):  # noqa: N805
                return list(set_cookies or [])

        class _Raw:
            headers = _Headers()

        self.raw = _Raw()

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json

    def close(self) -> None:
        self.closed = True


class FakeSession:
    """Returns canned responses by URL; records every call."""

    def __init__(self, routes: dict[str, FakeResponse | Exception] | None = None) -> None:
        self.routes = routes or {}
        self.calls: list[tuple[str, str]] = []

    def _answer(self, method: str, url: str):
        self.calls.append((method, url))
        result = self.routes.get(url)
        if result is None:
            raise ConnectionError(f"no route for {url}")
        if isinstance(result, Exception):
            raise result
        return result

    def get(self, url, **kwargs):
        return self._answer("GET", url)

    def options(self, url, **kwargs):
        return self._answer("OPTIONS", url)


@pytest.fixture
def resolver():
    return FakeResolver


@pytest.fixture
def settings():
    from cyberprofile.config import Settings

    return Settings()
