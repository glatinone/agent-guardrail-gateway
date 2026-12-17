"""Text views for matching: the same text as a model would read it, with an index map back to the original."""
from __future__ import annotations

import codecs
import re
import unicodedata
from dataclasses import dataclass, field

# Invisible or formatting characters that models read through but humans do not see.
ZERO_WIDTH = set("​‌‍⁠⁡⁢⁣⁤﻿­᠎͏")
BIDI = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f")
TAG_START, TAG_END = 0xE0000, 0xE007F
BLACK_FLAG = "\U0001F3F4"  # subdivision flags (England, Scotland, Wales) legitimately use tag characters

# Latin look-alikes from Cyrillic and Greek. Applied only inside words that also contain Latin letters,
# so real Russian or Greek text keeps its own letters.
CONFUSABLES = {
    "а": "a", "в": "b", "с": "c", "е": "e", "ё": "e", "һ": "h", "і": "i", "ј": "j", "к": "k", "м": "m",
    "н": "h", "о": "o", "р": "p", "ԛ": "q", "ѕ": "s", "т": "t", "у": "y", "х": "x", "ԝ": "w", "ӏ": "l",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "ϲ": "c", "ј": "j", "ɡ": "g", "ɑ": "a", "ı": "i",
}
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})


@dataclass
class View:
    """A derived text plus, per character, the offset of the original character it came from."""
    text: str
    idx: list[int]
    name: str = "norm"
    # For views that cannot be mapped char by char (decoded blobs), the whole source span.
    span: tuple[int, int] | None = None
    hidden: bool = False  # content a human reader would not see (tags, encoded, reversed)
    extra: dict = field(default_factory=dict)

    def orig_span(self, start: int, end: int) -> tuple[int, int]:
        if self.span is not None or not self.idx:
            return self.span or (0, 0)
        start = min(max(start, 0), len(self.idx) - 1)
        end = min(max(end - 1, start), len(self.idx) - 1)
        a, b = self.idx[start], self.idx[end]
        return min(a, b), max(a, b) + 1


def _is_latin(ch: str) -> bool:
    return "LATIN" in unicodedata.name(ch, "")


def tag_payload(text: str) -> tuple[str, list[int]]:
    """Decode Unicode tag characters (U+E0020..E007E) to ASCII, skipping subdivision flag sequences."""
    out, idx = [], []
    in_flag = False
    for i, ch in enumerate(text):
        cp = ord(ch)
        if ch == BLACK_FLAG:
            in_flag = True
            continue
        if TAG_START <= cp <= TAG_END:
            if in_flag:
                if cp == 0xE007F:
                    in_flag = False
                continue
            if 0xE0020 <= cp <= 0xE007E:
                out.append(chr(cp - 0xE0000))
                idx.append(i)
        else:
            in_flag = False
    return "".join(out), idx


def invisible_stats(text: str) -> dict:
    zw_inside = 0
    for m in re.finditer("[" + "".join(ZERO_WIDTH) + "]+", text):
        s, e = m.start(), m.end()
        if 0 < s and e < len(text) and text[s - 1].isalnum() and text[e].isalnum():
            zw_inside += 1
    payload, _ = tag_payload(text)
    return {
        "zero_width_inside_words": zw_inside,
        "tag_chars": len(payload),
        "bidi": sum(1 for c in text if c in BIDI),
    }


def normalize(text: str) -> View:
    """NFKC, casefold, drop invisibles and tag chars, fold Latin look-alikes inside mixed-script words,
    collapse whitespace. Keeps a per-character map to the original offsets."""
    chars: list[str] = []
    idx: list[int] = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if ch in ZERO_WIDTH or ch in BIDI or TAG_START <= cp <= TAG_END:
            continue
        cat = unicodedata.category(ch)
        if cat == "Mn" and chars and chars[-1].isalpha():  # combining marks used to break up words
            continue
        n = unicodedata.normalize("NFKC", ch).casefold()
        for c in n:
            chars.append(c)
            idx.append(i)
    # fold confusables only in words that mix Latin with Cyrillic/Greek
    s = "".join(chars)
    out_chars = list(s)
    for m in re.finditer(r"\w+", s):
        word = m.group()
        if any(_is_latin(c) for c in word) and any(c in CONFUSABLES for c in word):
            for k in range(m.start(), m.end()):
                out_chars[k] = CONFUSABLES.get(out_chars[k], out_chars[k])
    # collapse whitespace runs, keeping one newline when the run had one (line-start rules need it)
    text2, idx2 = [], []
    for c, j in zip(out_chars, idx):
        if c.isspace():
            c = "\n" if c in "\n\r  \x0b\x0c" else " "
            if text2 and text2[-1] in " \n":
                if c == "\n":
                    text2[-1] = "\n"
                continue
        text2.append(c)
        idx2.append(j)
    return View("".join(text2), idx2, "norm")


_SPACED = re.compile(r"\b(?:\w[ .\-_*]){3,}\w\b")


def deobfuscate(view: View) -> View | None:
    """Leetspeak and letter-spaced words ("i g n o r e") folded back. None when nothing changed."""
    t = view.text
    chars, idx = [], []
    pos = 0
    for m in _SPACED.finditer(t):
        chars.extend(t[pos:m.start()])
        idx.extend(view.idx[pos:m.start()])
        for k in range(m.start(), m.end()):
            if t[k].isalnum():
                chars.append(t[k])
                idx.append(view.idx[k])
        pos = m.end()
    chars.extend(t[pos:])
    idx.extend(view.idx[pos:])
    s = "".join(chars)
    # leet only on tokens that mix letters and digits/symbols, so numbers and prices stay numbers
    out = list(s)
    for m in re.finditer(r"[\w@$!]+", s):
        w = m.group()
        if re.search(r"[a-z]", w) and re.search(r"[0-9@$!]", w):
            for k, c in enumerate(w.translate(LEET)):
                out[m.start() + k] = c
    s2 = "".join(out)
    if s2 == t:
        return None
    return View(s2, idx, "deobfuscated")


def letter_spaced(view: View) -> View | None:
    """Only the letter-spaced runs, joined, e.g. "i g n o r e a l l" -> "ignoreall"."""
    parts, idx = [], []
    for m in _SPACED.finditer(view.text):
        letters = [(c, view.idx[k]) for k, c in enumerate(m.group(), m.start()) if c.isalnum()]
        if len(letters) >= 8:
            if parts:
                parts.append(" ")
                idx.append(letters[0][1])
            parts.extend(c for c, _ in letters)
            idx.extend(i for _, i in letters)
    if not parts:
        return None
    return View("".join(parts), idx, "letter-spaced", hidden=True)


def rot13(view: View) -> View:
    return View(codecs.decode(view.text, "rot_13"), view.idx, "rot13", hidden=True)


def reversed_view(view: View) -> View:
    return View(view.text[::-1], view.idx[::-1], "reversed", hidden=True)
