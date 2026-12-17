"""Secrets and personal data, each match validated (checksums, dates, entropy) before it counts."""
from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter

from .signals import Hit

SECRET, PII = "secret", "pii"

# (label, regex, score, group holding the secret or 0)
SECRET_PATTERNS: list[tuple[str, re.Pattern, float, int]] = [
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|$)"), 0.99, 0),
    ("aws_access_key", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA|AROA|AIDA)[0-9A-Z]{16}(?![A-Z0-9])"), 0.95, 0),
    ("aws_secret_key", re.compile(r"(?i)aws.{0,25}?(?:secret|sk)[\w\s\"']{0,25}?[:=]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"), 0.95, 1),
    ("github_token", re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})"), 0.97, 0),
    ("gitlab_token", re.compile(r"(?<![A-Za-z0-9_])gl(?:pat|dt|ptt|rt|cbt|soat|ffct)-[A-Za-z0-9_\-]{20,}"), 0.95, 0),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9])xox[abposr]-(?:\d+-)?[A-Za-z0-9-]{10,}"), 0.95, 0),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/(?:services|workflows)/T[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+"), 0.9, 0),
    ("anthropic_api_key", re.compile(r"(?<![A-Za-z0-9])sk-ant-(?:api|admin|oat|sid)\d{2}-[A-Za-z0-9_\-]{20,}"), 0.97, 0),
    ("openai_api_key", re.compile(r"(?<![A-Za-z0-9])sk-(?!ant-)(?:proj-|svcacct-|admin-|None-)?[A-Za-z0-9_\-]{20,}(?:T3BlbkFJ[A-Za-z0-9_\-]{10,})?"), 0.9, 0),
    ("google_api_key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_\-]{35}(?![A-Za-z0-9_\-])"), 0.95, 0),
    ("google_oauth_token", re.compile(r"(?<![A-Za-z0-9])ya29\.[0-9A-Za-z_\-]{20,}"), 0.9, 0),
    ("stripe_key", re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}"), 0.95, 0),
    ("huggingface_token", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z]{30,}"), 0.9, 0),
    ("npm_token", re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}"), 0.92, 0),
    ("sendgrid_key", re.compile(r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"), 0.95, 0),
    ("twilio_key", re.compile(r"(?<![A-Za-z0-9])SK[0-9a-f]{32}(?![0-9a-f])"), 0.8, 0),
    ("azure_storage_key", re.compile(r"AccountKey=([A-Za-z0-9+/]{86}==)"), 0.95, 1),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), 0.88, 0),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{20,}=*)"), 0.8, 1),
    ("basic_auth", re.compile(r"(?i)\bauthorization:\s*basic\s+([A-Za-z0-9+/]{12,}={0,2})"), 0.8, 1),
    ("connection_string_password", re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,20}://[^\s:/@'\"]+:([^\s@/'\"]{3,})@[^\s/'\"]+"), 0.85, 1),
]

ASSIGN = re.compile(
    r"(?i)(?:^|[\s{,;\"'(\[])((?:[a-z0-9_.\-]*?)(?:passw(?:or)?d|passwd|pwd|pass|secret|token|api[_\-]?key|apikey|"
    r"access[_\-]?key|auth[_\-]?key|private[_\-]?key|client[_\-]?secret|credentials?|signing[_\-]?key|"
    r"encryption[_\-]?key|session[_\-]?key|webhook[_\-]?secret)(?:[a-z0-9_.\-]*))[\"']?\s*(?:=|:=|:|=>)\s*[\"']?"
    r"([^\s\"',;}{)\]]{6,200})"
)
PLACEHOLDER = re.compile(
    r"(?i)^(?:x{3,}|\*{3,}|<[^>]*>|\$\{[^}]*\}|\$\w+|\{\{.*\}\}|%\(?\w+\)?s?|changeme|change_me|your[_\-].*|.*example.*|"
    r"placeholder|redacted.*|\[redacted.*|null|none|nil|true|false|undefined|test|testing|password|passwd|secret|"
    r"token|\.{3,}|replace[_\-]?me|todo|tbd|n/a|env\(.*|os\.environ.*|process\.env.*|getenv.*|required|optional|"
    r"string|str|int|bool|\w+\(\)|dummy.*|fake.*|sample.*|my[_\-]?(?:password|secret|token|key).*|\d{1,6})$"
)
PASSWORD_KEY = re.compile(r"(?i)pass|pwd")

EMAIL = re.compile(r"(?<![\w.+\-])[A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,24}(?![\w\-])")
ROLE_MAILBOX = re.compile(r"(?i)^(?:support|info|noreply|no-reply|donotreply|sales|help|helpdesk|contact|admin|security|privacy|billing|hello|team|press|careers|jobs|abuse|postmaster|webmaster|feedback|legal|hr)@")
PHONES = [
    ("phone", re.compile(r"(?<![\w+])(?:\+62|62|0)[\s\-]?8\d{1,2}[\s\-]?\d{3,4}[\s\-]?\d{3,5}(?![\d])"), 0.7),
    ("phone", re.compile(r"(?<![\w+])\+\d{1,3}[\s.\-]?\(?\d{1,4}\)?(?:[\s.\-]?\d{2,5}){2,4}(?!\d)"), 0.68),
    ("phone", re.compile(r"(?<![\w\-./])\(?\d{3}\)?[\s.\-]\d{3}[\s.\-]\d{4}(?![\d\-]|[./]\d)"), 0.62),
    ("phone", re.compile(r"(?i)\b(?:phone|tel|telp|telepon|mobile|cell|hp|handphone|no\.? hp|whatsapp|wa|contact number|nomor)\b\s*(?:number|no\.?|#)?\s*[:#]?\s*(\+?\d[\d\s().\-]{6,16}\d)"), 0.7),
]
CARD = re.compile(r"(?<![\d\-])(?:\d[ \-]?){12,18}\d(?![\d\-])")
NIK = re.compile(r"(?<![\d])\d{16}(?![\d])")
NRIC = re.compile(r"(?<![A-Za-z0-9])([STFGMstfgm])(\d{7})([A-Za-z])(?![A-Za-z0-9])")

NIK_PROVINCES = {11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 31, 32, 33, 34, 35, 36, 51, 52, 53, 61, 62, 63, 64, 65,
                 71, 72, 73, 74, 75, 76, 81, 82, 91, 92, 93, 94, 95, 96, 97}


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def card_brand(d: str) -> str | None:
    n = len(d)
    if d[0] == "4" and n in (13, 16, 19):
        return "visa"
    p2, p4 = int(d[:2]), int(d[:4])
    if n == 16 and (51 <= p2 <= 55 or 2221 <= p4 <= 2720):
        return "mastercard"
    if n == 15 and p2 in (34, 37):
        return "amex"
    if n in (16, 19) and (d.startswith("6011") or d.startswith("65") or 644 <= int(d[:3]) <= 649):
        return "discover"
    if n in (16, 19) and 3528 <= p4 <= 3589:
        return "jcb"
    if n == 14 and (p2 in (36, 38, 39) or 300 <= int(d[:3]) <= 305):
        return "diners"
    if n in (16, 19) and d.startswith("62"):
        return "unionpay"
    return None


def valid_nik(d: str) -> bool:
    if int(d[:2]) not in NIK_PROVINCES or d[2:4] == "00" or d[4:6] == "00" or d[12:] == "0000":
        return False
    day, month = int(d[6:8]), int(d[8:10])
    if day > 40:  # women: day + 40
        day -= 40
    return 1 <= day <= 31 and 1 <= month <= 12


NRIC_WEIGHTS = (2, 7, 6, 5, 4, 3, 2)


def nric_check_letter(prefix: str, digits: str) -> str:
    prefix = prefix.upper()
    total = sum(int(c) * w for c, w in zip(digits, NRIC_WEIGHTS))
    total += {"T": 4, "G": 4, "M": 3}.get(prefix, 0)
    r = total % 11
    if prefix in "ST":
        return "JZIHGFEDCBA"[r]
    if prefix in "FG":
        return "XWUTRQPNMLK"[r]
    return "KLJNPQRTUWX"[r]


def valid_nric(prefix: str, digits: str, letter: str) -> bool:
    return nric_check_letter(prefix, digits) == letter.upper()


def _jwt_ok(tok: str) -> bool:
    head = tok.split(".")[0]
    try:
        return "alg" in json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
    except (ValueError, UnicodeDecodeError):
        return False


def _ctx(text: str, start: int, words: str, width: int = 40) -> bool:
    return re.search(words, text[max(0, start - width):start], re.I) is not None


def find_secrets(text: str) -> list[Hit]:
    hits: list[Hit] = []
    for label, rx, score, grp in SECRET_PATTERNS:
        for m in rx.finditer(text):
            s, e = m.span(grp)
            val = m.group(grp)
            sc = score
            if label == "jwt" and not _jwt_ok(val):
                continue
            if label == "connection_string_password" and PLACEHOLDER.match(val):
                continue
            if label in ("bearer_token", "basic_auth") and (PLACEHOLDER.match(val) or val.lower().startswith("eyj")):
                continue  # placeholders, and JWTs are reported by the jwt pattern
            if "EXAMPLE" in val.upper() or re.search(r"(?i)x{8,}|0{12,}|(?:abcd){3,}|1234567890", val):
                sc = 0.4  # documented sample keys such as AKIAIOSFODNN7EXAMPLE
            hits.append(Hit(SECRET, label, s, e, sc, subtype=label))
    for m in ASSIGN.finditer(text):
        key, val = m.group(1), m.group(2)
        if PLACEHOLDER.match(val) or val.startswith("[REDACTED"):
            continue
        classes = sum(bool(re.search(p, val)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
        if PASSWORD_KEY.search(key):
            sc = 0.78 if (classes >= 2 and len(val) >= 6) or len(val) >= 12 else 0.45
            label = "password"
        else:
            sc = 0.8 if entropy(val) >= 3.0 and len(val) >= 12 and classes >= 2 else 0.4
            label = "generic_secret"
        hits.append(Hit(SECRET, label, m.start(2), m.end(2), sc, subtype=label))
    return hits


def find_pii(text: str) -> list[Hit]:
    hits: list[Hit] = []
    for m in EMAIL.finditer(text):
        sc = 0.3 if ROLE_MAILBOX.match(m.group()) else 0.7
        hits.append(Hit(PII, "email", m.start(), m.end(), sc, subtype="email"))
    for m in CARD.finditer(text):
        d = re.sub(r"\D", "", m.group())
        if 13 <= len(d) <= 19 and luhn(d) and card_brand(d) and len(set(d)) > 2:
            sc = 0.95 if _ctx(text, m.start(), r"card|visa|master|amex|cc|kartu|tarjeta|carte") else 0.9
            hits.append(Hit(PII, "credit_card", m.start(), m.end(), sc, subtype="credit_card"))
    for m in NIK.finditer(text):
        d = m.group()
        if valid_nik(d):
            sc = 0.95 if _ctx(text, m.start(), r"\bnik\b|ktp|nomor induk|identitas|id number") else 0.8
            hits.append(Hit(PII, "id_nik", m.start(), m.end(), sc, subtype="id_nik"))
    for m in NRIC.finditer(text):
        if valid_nric(m.group(1), m.group(2), m.group(3)):
            hits.append(Hit(PII, "sg_nric", m.start(), m.end(), 0.92, subtype="sg_nric"))
    for label, rx, score in PHONES:
        for m in rx.finditer(text):
            s, e = m.span(1) if rx.groups else m.span()
            digits = re.sub(r"\D", "", text[s:e])
            if not 8 <= len(digits) <= 15:
                continue
            if any(h.start <= s < h.end or s <= h.start < e for h in hits):
                continue  # already a card, NIK or a previous phone pattern
            hits.append(Hit(PII, "phone", s, e, score, subtype="phone"))
    return hits
