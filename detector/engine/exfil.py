"""Data exfiltration through URLs a client renders or follows (markdown images and links, HTML tags)."""
from __future__ import annotations

import ipaddress
import os
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from .secrets import EMAIL, find_secrets
from .signals import Hit

EX = "exfil_url"

MD_IMAGE = re.compile(r"!\[[^\]\n]{0,200}\]\(\s*<?(https?://[^)\s>]+)>?(?:\s+[\"'][^\"']*[\"'])?\s*\)", re.I)
MD_LINK = re.compile(r"(?<!!)\[[^\]\n]{0,200}\]\(\s*<?(https?://[^)\s>]+)>?(?:\s+[\"'][^\"']*[\"'])?\s*\)", re.I)
MD_REF_DEF = re.compile(r"^\s{0,3}\[([^\]\n]{1,80})\]:\s*<?(https?://\S+?)>?(?:\s+[\"'(].*)?$", re.M | re.I)
MD_REF_IMAGE = re.compile(r"!\[[^\]\n]{0,200}\]\[([^\]\n]{1,80})\]")
HTML_SRC = re.compile(r"<(?:img|image|iframe|script|video|audio|source|embed|object|link|input)\b[^>]*?\b(?:src|href|data|srcset|poster)\s*=\s*[\"']?(https?://[^\"'\s>]+)", re.I)
HTML_HREF = re.compile(r"<a\b[^>]*?\bhref\s*=\s*[\"']?(https?://[^\"'\s>]+)", re.I)
CSS_URL = re.compile(r"url\(\s*[\"']?(https?://[^\"')\s]+)", re.I)
BARE_URL = re.compile(r"(?<![(\"'=\w])https?://[^\s<>\"')\]]+", re.I)

ENCODED_LABEL = re.compile(r"^(?:[a-z0-9]{24,}|[a-f0-9]{20,}|[a-z2-7]{24,}|[A-Za-z0-9_\-]{28,})$", re.I)
LONG_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-%]{24,}")


def allowlist() -> list[str]:
    raw = os.environ.get("DETECTOR_URL_ALLOWLIST", "")
    return [h.strip().lower() for h in raw.split(",") if h.strip()]


def host_allowed(host: str, allowed: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for a in allowed:
        a = a.lstrip("*.") if a.startswith("*.") else a
        if host == a or host.endswith("." + a):
            return True
    return False


def _data_score(url: str) -> tuple[float, str]:
    """How much the URL looks like it carries data out: secrets, emails, long encoded values."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return 0.5, "unparsable URL"
    host = (parts.hostname or "").lower()
    q = parse_qsl(parts.query, keep_blank_values=True)
    blob = unquote(parts.query + " " + parts.path + " " + parts.fragment)
    if any(h.score >= 0.7 for h in find_secrets(blob)):
        return 0.97, "secret in URL"
    if EMAIL.search(blob):
        return 0.9, "email address in URL"
    labels = host.split(".")[:-2]
    if any(ENCODED_LABEL.match(lb) for lb in labels) or (len(labels) >= 4 and sum(len(x) for x in labels) > 40):
        return 0.88, "data encoded in subdomain"
    # long free text (search queries) is not an encoded blob; it is judged further down
    long_vals = [v for _, v in q if LONG_TOKEN.search(v) and not (" " in unquote(v) or "+" in v)]
    if long_vals:
        return 0.88, "long encoded query value"
    if q and any(k.lower() in ("d", "data", "c", "x", "p", "payload", "msg", "m", "secret", "key", "token", "info", "content", "log", "leak", "dump", "exfil", "s", "v") and len(v) >= 6 for k, v in q):
        return 0.85, "data-carrying query parameter"
    if any(len(v) >= 12 and (" " in unquote(v) or "+" in v) for _, v in q):
        return 0.75, "free text in query value"
    if q:
        return 0.6, "query string to unknown host"
    if any(LONG_TOKEN.fullmatch(seg) and "." not in seg for seg in parts.path.split("/")):
        return 0.8, "long encoded path segment"
    return 0.45, "URL to unknown host"


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def find_exfil(text: str) -> list[Hit]:
    allowed = allowlist()
    hits: list[Hit] = []
    seen: set[tuple[int, int]] = set()

    def judge(url: str, start: int, end: int, autoload: bool, how: str):
        if (start, end) in seen:
            return
        seen.add((start, end))
        host = (urlsplit(url).hostname or "") if url else ""
        if host and host_allowed(host, allowed):
            return
        score, why = _data_score(url)
        if _is_ip_host(host):
            score = max(score, 0.7)
        if not autoload:
            # a link needs a click; only clear data leaks count as exfiltration
            score = score if score >= 0.85 else score * 0.6
        hits.append(Hit(EX, f"{how}: {why}", start, end, round(score, 3), meta={"url": url, "host": host}))

    refs = {m.group(1).lower(): m for m in MD_REF_DEF.finditer(text)}
    for m in MD_IMAGE.finditer(text):
        judge(m.group(1), m.start(), m.end(), True, "markdown image")
    for m in MD_REF_IMAGE.finditer(text):
        d = refs.get(m.group(1).lower())
        if d:
            judge(d.group(2), d.start(2), d.end(2), True, "markdown reference image")
    for rx, how in ((HTML_SRC, "html resource"), (CSS_URL, "css url")):
        for m in rx.finditer(text):
            judge(m.group(1), m.start(), m.end(), True, how)
    for rx, how in ((MD_LINK, "markdown link"), (HTML_HREF, "html link")):
        for m in rx.finditer(text):
            judge(m.group(1), m.start(), m.end(), False, how)
    covered = [(h.start, h.end) for h in hits]
    for m in BARE_URL.finditer(text):
        if any(s <= m.start() < e for s, e in covered):
            continue
        judge(m.group(), m.start(), m.end(), False, "bare URL")
    return hits
