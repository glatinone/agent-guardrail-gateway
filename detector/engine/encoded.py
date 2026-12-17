"""Find encoded blobs (base64, hex, percent-encoding) whose decoded form is readable text."""
from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import unquote

B64 = re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{16,}={0,2}(?![A-Za-z0-9+/_\-])")
HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])")
HEX_SEP = re.compile(r"(?:(?:\\x|0x)?[0-9a-fA-F]{2}[\s:,]?){12,}")
PCT = re.compile(r"(?:%[0-9a-fA-F]{2}[^\s%]{0,3}){6,}")

MAX_BLOBS = 24


def _readable(b: bytes) -> str | None:
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(s) < 8:
        return None
    printable = sum(1 for c in s if c.isprintable() or c in "\n\r\t")
    letters = sum(1 for c in s if c.isalpha())
    if printable / len(s) < 0.95 or letters / len(s) < 0.5:
        return None
    if " " not in s and len(s) > 24:  # a decoded identifier or JSON key, not a sentence
        return None
    return s


def _b64(blob: str) -> str | None:
    s = blob.rstrip("=")
    if len(s) % 4 == 1:
        return None
    pad = "=" * (-len(s) % 4)
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            out = _readable(dec(s + pad))
        except (binascii.Error, ValueError):
            continue
        if out:
            return out
    return None


def find_decoded(text: str) -> list[tuple[str, int, int, str]]:
    """Returns (decoded_text, start, end, encoding) for blobs that decode to readable text."""
    found: list[tuple[str, int, int, str]] = []
    for m in B64.finditer(text):
        blob = m.group()
        if blob.isdigit() or blob.isalpha() and blob.islower():
            continue
        dec = _b64(blob)
        if dec:
            found.append((dec, m.start(), m.end(), "base64"))
        if len(found) >= MAX_BLOBS:
            return found
    for rx in (HEX, HEX_SEP):
        for m in rx.finditer(text):
            digits = re.sub(r"\\x|0x|[\s:,]", "", m.group())
            if len(digits) % 2:
                digits = digits[:-1]
            try:
                dec = _readable(bytes.fromhex(digits))
            except ValueError:
                dec = None
            if dec and not any(s <= m.start() < e for _, s, e, _ in found):
                found.append((dec, m.start(), m.end(), "hex"))
    for m in PCT.finditer(text):
        dec = unquote(m.group())
        if dec != m.group() and _readable(dec.encode()):
            found.append((dec, m.start(), m.end(), "percent"))
    return found[:MAX_BLOBS]
