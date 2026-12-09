"""Platform registry and safe public username checks.

Only the public profile URL is requested (one GET per platform, no login, no CAPTCHA handling, no API abuse).
Many platforms hide profiles behind login walls or block automated clients; those results are reported as
``inconclusive`` rather than guessed. A matching username never proves identity.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, quote_plus

from cyberprofile.utils.errors import ValidationError
from cyberprofile.utils.validators import validate_keyword

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,50}$")
DISCLAIMER = ("Results come from public profile URLs and public search pages only. A matching username or name "
              "does not prove that accounts belong to the same person.")
MAX_BODY = 300_000


@dataclass(frozen=True)
class PlatformSpec:
    key: str
    name: str
    tab: str
    url_template: str  # "" = no public profile-by-username URL
    reliable_status: bool = True  # HTTP 404 reliably means "no such profile"
    not_found_markers: tuple[str, ...] = ()
    login_markers: tuple[str, ...] = ()
    enabled: bool = True
    note: str = ""

    def profile_url(self, username: str) -> str:
        return self.url_template.format(username=quote(username, safe="")) if self.url_template else ""


_LOGIN = ("/login", "/accounts/login", "/signin", "/authwall", "login?")

PLATFORMS: list[PlatformSpec] = [
    PlatformSpec("facebook", "Facebook", "Facebook", "https://www.facebook.com/{username}", False,
                 ("this content isn't available", "page not found"), _LOGIN, note="Login wall common."),
    PlatformSpec("instagram", "Instagram", "Instagram", "https://www.instagram.com/{username}/", False,
                 ("page not found", "sorry, this page isn't available"), _LOGIN, note="Login wall common."),
    PlatformSpec("tiktok", "TikTok", "TikTok", "https://www.tiktok.com/@{username}", False,
                 ("couldn't find this account",), _LOGIN),
    PlatformSpec("youtube", "YouTube", "YouTube", "https://www.youtube.com/@{username}", True),
    PlatformSpec("x", "X / Twitter", "X / Twitter", "https://x.com/{username}", False,
                 ("this account doesn't exist",), _LOGIN, note="Profiles render client-side; usually inconclusive."),
    PlatformSpec("reddit", "Reddit", "Reddit", "https://www.reddit.com/user/{username}/about.json", True,
                 note="Uses Reddit's public JSON profile endpoint."),
    PlatformSpec("github", "GitHub", "GitHub", "https://github.com/{username}", True),
    PlatformSpec("discord", "Discord", "Discord", "", note="Discord has no public profile-by-username URL."),
    PlatformSpec("telegram", "Telegram", "Telegram", "https://t.me/{username}", False,
                 ("if you have telegram, you can contact",), note="t.me answers 200 for any name; checked by page content."),
    PlatformSpec("twitch", "Twitch", "Twitch", "https://www.twitch.tv/{username}", False),
    PlatformSpec("pinterest", "Pinterest", "Pinterest", "https://www.pinterest.com/{username}/", True),
    PlatformSpec("linkedin", "LinkedIn", "LinkedIn", "https://www.linkedin.com/in/{username}", False, (), _LOGIN,
                 note="LinkedIn blocks automated access; results are usually inconclusive."),
    PlatformSpec("snapchat", "Snapchat", "Snapchat", "https://www.snapchat.com/add/{username}", True),
    PlatformSpec("gitlab", "GitLab", "Other", "https://gitlab.com/{username}", True),
    PlatformSpec("medium", "Medium", "Other", "https://medium.com/@{username}", True),
    PlatformSpec("devto", "DEV Community", "Other", "https://dev.to/{username}", True),
    PlatformSpec("hackernews", "Hacker News", "Other", "https://news.ycombinator.com/user?id={username}", False,
                 ("no such user",)),
    PlatformSpec("keybase", "Keybase", "Other", "https://keybase.io/{username}", True),
    PlatformSpec("steam", "Steam", "Other", "https://steamcommunity.com/id/{username}", False,
                 ("the specified profile could not be found",)),
    PlatformSpec("soundcloud", "SoundCloud", "Other", "https://soundcloud.com/{username}", True),
    PlatformSpec("vimeo", "Vimeo", "Other", "https://vimeo.com/{username}", True),
    PlatformSpec("mastodon", "Mastodon (mastodon.social)", "Other", "https://mastodon.social/@{username}", True),
    PlatformSpec("dockerhub", "Docker Hub", "Other", "https://hub.docker.com/v2/users/{username}/", True),
    PlatformSpec("pypi", "PyPI", "Other", "https://pypi.org/user/{username}/", True),
    PlatformSpec("npm", "npm", "Other", "https://www.npmjs.com/~{username}", True),
]
PLATFORM_BY_KEY: dict[str, PlatformSpec] = {p.key: p for p in PLATFORMS}

SEARCH_LINKS: list[tuple[str, str]] = [
    ("DuckDuckGo", "https://duckduckgo.com/?q={q}"),
    ("Google", "https://www.google.com/search?q={q}"),
    ("Bing", "https://www.bing.com/search?q={q}"),
    ("GitHub users", "https://github.com/search?type=users&q={q}"),
    ("Reddit", "https://www.reddit.com/search/?type=user&q={q}"),
    ("YouTube", "https://www.youtube.com/results?search_query={q}"),
    ("X / Twitter", "https://x.com/search?f=user&q={q}"),
    ("LinkedIn", "https://www.linkedin.com/search/results/people/?keywords={q}"),
    ("Facebook", "https://www.facebook.com/search/people/?q={q}"),
]


def platform_keys_for_tab(tab_name: str) -> list[str]:
    tab = (tab_name or "").strip()
    if tab in ("", "All Platforms"):
        return [p.key for p in PLATFORMS if p.enabled]
    if tab == "Other Platforms":
        tab = "Other"
    return [p.key for p in PLATFORMS if p.enabled and p.tab == tab]


def validate_username(username: str) -> str:
    text = (username or "").strip().lstrip("@")
    if not USERNAME_RE.match(text):
        raise ValidationError("Username may contain only letters, digits, '.', '_' and '-' (1-50 characters).")
    return text


def _row(spec: PlatformSpec, username: str, status: str, confidence: str, url: str, detail: str) -> dict[str, Any]:
    return {"platform": spec.name, "key": spec.key, "username": username, "status": status, "confidence": confidence,
            "url": url, "detail": detail}


def _check_one(spec: PlatformSpec, username: str, timeout: float, user_agent: str, http_get) -> dict[str, Any]:
    url = spec.profile_url(username)
    if not url:
        return _row(spec, username, "unsupported", "", "", spec.note or "No public profile URL.")
    try:
        response = http_get(url, timeout=timeout, headers={"User-Agent": user_agent, "Accept-Language": "en"},
                            allow_redirects=True)
    except Exception as exc:
        return _row(spec, username, "inconclusive", "low", url, f"Request failed: {type(exc).__name__}")
    status = response.status_code
    final_url = str(getattr(response, "url", url) or url)
    try:
        body = (response.text or "")[:MAX_BODY].lower()
    except Exception:
        body = ""
    if status == 404 or status == 410:
        return _row(spec, username, "not_found", "high" if spec.reliable_status else "medium", url, f"HTTP {status}")
    if status in (401, 403, 429, 999) or status >= 500:
        return _row(spec, username, "inconclusive", "low", url, f"HTTP {status} (blocked, rate limited or unavailable)")
    if status != 200:
        return _row(spec, username, "inconclusive", "low", url, f"HTTP {status}")
    if any(m in final_url.lower() for m in spec.login_markers):
        return _row(spec, username, "inconclusive", "low", url, "Redirected to a login page.")
    if any(m in body for m in spec.not_found_markers):
        return _row(spec, username, "not_found", "medium", url, "Page reports that the profile does not exist.")
    if spec.reliable_status:
        return _row(spec, username, "found", "high", url, "Public profile URL returned HTTP 200.")
    return _row(spec, username, "inconclusive", "low", url, "HTTP 200, but this platform answers 200 for unknown names too.")


def check_username(username: str, keys: list[str] | None, *, timeout: float = 15, user_agent: str = "",
                   http_get=None, max_workers: int = 8) -> list[dict[str, Any]]:
    username = validate_username(username)
    specs = [PLATFORM_BY_KEY[k] for k in (keys or PLATFORM_BY_KEY) if k in PLATFORM_BY_KEY]
    if http_get is None:
        import requests

        http_get = requests.get
    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(specs) or 1))) as pool:
        return list(pool.map(lambda s: _check_one(s, username, timeout, user_agent, http_get), specs))


def cross_platform_search(query: str, *, timeout: float = 15, user_agent: str = "", http_get=None) -> dict[str, Any]:
    """Username-like queries are checked on every platform; any query also gets public search links."""
    text = validate_keyword(query, min_len=2, max_len=100)
    results: list[dict[str, Any]] = []
    kind = "name"
    if USERNAME_RE.match(text.lstrip("@")):
        kind = "username"
        results += check_username(text, None, timeout=timeout, user_agent=user_agent, http_get=http_get)
    q = quote_plus(text)
    for name, template in SEARCH_LINKS:
        results.append({"platform": name, "key": "search", "username": "", "status": "search_link", "confidence": "n/a",
                        "url": template.format(q=q), "detail": "Public search page - review results manually."})
    return {"query": text, "kind": kind, "results": results, "disclaimer": DISCLAIMER}
