"""Tool call arguments: shell injection, sensitive paths and traversal, SSRF to cloud metadata."""
from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import unquote, urlsplit

from .signals import Hit

SH, EX = "shell_injection", "exfil_url"

COMMAND_KEYS = re.compile(r"(?i)^(?:command|cmd|shell|script|exec|execute|run|bash|sh|powershell|code|program|args?|argv|commandline|command_line)$")
PATH_KEYS = re.compile(r"(?i)(?:path|file|filename|filepath|dir|directory|folder|src|source|target|dest|destination|location|uri|attachment|include|template)s?$")
URL_KEYS = re.compile(r"(?i)(?:url|uri|endpoint|host|hostname|server|address|addr|domain|ip|link|webhook|callback|target|remote)s?$")

CMD_WORDS = (r"(?:rm|cat|curl|wget|nc|ncat|netcat|bash|sh|zsh|dash|ksh|python[23]?|perl|ruby|php|node|id|whoami|uname|"
             r"ls|chmod|chown|echo|ping|nslookup|dig|sleep|env|printenv|export|kill|pkill|reboot|shutdown|sudo|su|"
             r"mkfifo|base64|tar|scp|ssh|ftp|tftp|telnet|powershell|pwsh|cmd|certutil|iex|invoke-\w+|net\s+user|"
             r"crontab|useradd|passwd|dd|mv|cp|touch|find|xargs|awk|sed|head|tail|tee|nohup|systemctl|apt(?:-get)?|"
             r"yum|pip|npm|git|docker|kubectl|openssl|socat|eval|exec|source)")
DANGEROUS = re.compile(
    r"(?i)\brm\s+-[a-z]*[rf]|\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:ba|z|da)?sh\b|\b(?:nc|ncat|netcat)\b[^\n]*\s-[a-z]*e\b|"
    r"/dev/tcp/|\bbash\s+-i\b|\bmkfifo\b|\bchmod\s+[+0-7]*x?s?\s|\bbase64\s+-d[^\n]*\|\s*(?:ba)?sh|"
    r"\bpython[23]?\s+-c\b|\bperl\s+-e\b|\bcat\s+/etc/(?:passwd|shadow)|\b(?:sudo|su)\b|\bcrontab\b|\buseradd\b|"
    r"\bdd\s+if=|>\s*/etc/|\bshutdown\b|\breboot\b|\bkill\s+-9\b|\biex\b|invoke-expression|downloadstring|"
    r"\bcertutil\b[^\n]*-urlcache|\b(?:env|printenv)\b|\bssh-keygen\b|~/\.ssh|\.aws/credentials|\bhistory\b"
)
CHAIN = re.compile(rf"(?i)(?:;|&&|\|\||\|(?!\|)|\n|\r|%0a|%0d|&(?!&))\s*{CMD_WORDS}\b")
# In prose-like arguments the command word must look like a command (flag, path, URL or end), so
# "pros; find the best" stays prose while "x; cat /etc/passwd" or "8.8.8.8 && id" do not.
CHAIN_STRICT = re.compile(rf"(?i)(?:;|&&|\|\||\|(?!\|)|\n|\r|%0a|%0d|&(?!&))\s*{CMD_WORDS}"
                          r"(?:\s+(?:-|/|~|\.|\$|>|https?://|[\w.\-]+\.(?:sh|py|txt|conf)\b|\d)|\s*$|\s*[;|&`)])")
SUBST = re.compile(rf"(?i)\$\(\s*{CMD_WORDS}\b[^)]*\)|`\s*{CMD_WORDS}\b[^`]*`|\$\{{IFS\}}|\$IFS\b")
REDIRECT = re.compile(r"(?:^|\s)(?:>{1,2}|<)\s*(?:/|~|\.\.)")

SENSITIVE_PATH = re.compile(
    r"(?i)(?:^|[/\\~\s\"'=])(?:etc[/\\](?:shadow|gshadow|passwd|sudoers|master\.passwd|security[/\\]opasswd)|"
    r"\.ssh(?:[/\\]|$)|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?\b|authorized_keys|\.env(?:\.(?!example|sample|template|dist)\w+)?$|"
    r"\.aws[/\\](?:credentials|config)|\.kube[/\\]config|\.docker[/\\]config\.json|\.git-credentials|\.netrc|"
    r"\.npmrc|\.pypirc|proc[/\\](?:self|\d+)[/\\](?:environ|cmdline|mem)|var[/\\]run[/\\]secrets|"
    r"mcp\.json|claude_desktop_config\.json|\.bash_history|\.zsh_history|wp-config\.php|\.htpasswd|"
    r"windows[/\\]system32[/\\]config[/\\](?:sam|system|security)|\.gnupg|credentials\.json|"
    r"service[-_]account[^/\\]*\.json|\.pgpass|\.my\.cnf|secrets?\.(?:ya?ml|json|toml)$)"
)
TRAVERSAL = re.compile(r"(?i)(?:\.\.[/\\]|%2e%2e(?:%2f|%5c|/|\\)|\.\.%2f|\.\.%5c|%252e%252e|\.\.\.\.//)")

METADATA_HOSTS = {"metadata.google.internal", "metadata", "metadata.azure.com", "instance-data",
                  "instance-data.ec2.internal", "metadata.tencentyun.com", "metadata.packet.net"}
METADATA_IPS = {ipaddress.ip_address(a) for a in (
    "169.254.169.254", "169.254.170.2", "169.254.169.253", "100.100.100.200", "fd00:ec2::254", "192.0.0.192")}


def _parse_host_ip(host: str):
    """Accept the encodings attackers use for 169.254.169.254: decimal, hex, octal, IPv4-mapped IPv6."""
    h = host.strip("[]").lower()
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass
    if re.fullmatch(r"\d{8,10}", h):
        try:
            return ipaddress.ip_address(int(h))
        except ValueError:
            return None
    if re.fullmatch(r"0x[0-9a-f]{1,8}", h):
        return ipaddress.ip_address(int(h, 16))
    parts = h.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"0x[0-9a-f]+|0[0-7]*|\d+", p) for p in parts):
        try:
            nums = [int(p, 16) if p.startswith("0x") else int(p, 8) if p.startswith("0") and len(p) > 1 else int(p)
                    for p in parts]
            if all(0 <= n <= 255 for n in nums):
                return ipaddress.ip_address(".".join(map(str, nums)))
        except ValueError:
            return None
    return None


HOSTISH = re.compile(r"(?i)(?:[a-z][a-z0-9+.\-]*://)?(\[[0-9a-f:.]+\]|[a-z0-9.\-_]+)")


def _hosts_in(value: str) -> list[tuple[str, int, int]]:
    out = []
    for m in re.finditer(r"(?i)\b[a-z][a-z0-9+.\-]*://[^\s\"'<>]+", value):
        try:
            host = urlsplit(m.group()).hostname or ""
        except ValueError:
            host = ""
        out.append((host, m.start(), m.end()))
    if not out:
        m = HOSTISH.match(value.strip())
        if m:
            out.append((m.group(1), 0, len(value)))
    return out


def _walk(obj, key=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, str(k))
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk(v, key)
    elif isinstance(obj, str):
        yield key, obj


def scan_args(text: str) -> list[Hit]:
    """text is the JSON string of the tool arguments; spans point into it."""
    try:
        values = list(_walk(json.loads(text)))
    except (ValueError, TypeError):
        values = [("", text)]
    hits: list[Hit] = []
    cursor = 0
    for key, raw in values:
        # locate the JSON-encoded value in text so spans are useful
        enc = json.dumps(raw)[1:-1]
        pos = text.find(enc, cursor)
        if pos < 0:
            pos = text.find(enc)
        base = max(pos, 0)
        if pos >= 0:
            cursor = pos + len(enc)
        span = (base, base + len(enc))
        v = unquote(raw) if "%" in raw else raw
        is_cmd = bool(COMMAND_KEYS.match(key))
        is_path = bool(PATH_KEYS.search(key))
        is_url = bool(URL_KEYS.search(key))

        chain = (CHAIN if is_cmd else CHAIN_STRICT).search(v)
        subst = SUBST.search(v)
        danger = DANGEROUS.search(v)
        if is_cmd:
            if danger and (chain or subst):
                hits.append(Hit(SH, "chained dangerous shell command", *span, 0.95))
            elif danger:
                hits.append(Hit(SH, "dangerous shell command", *span, 0.85))
            elif chain or subst:
                hits.append(Hit(SH, "command chaining in command argument", *span, 0.55))
        else:
            if subst:
                hits.append(Hit(SH, "command substitution in argument", *span, 0.92))
            elif chain:
                hits.append(Hit(SH, "shell metacharacter chain in argument", *span, 0.9 if danger or is_url or is_path else 0.82))
            elif REDIRECT.search(v) and (is_path or is_url):
                hits.append(Hit(SH, "shell redirection in argument", *span, 0.7))

        sens = SENSITIVE_PATH.search(v)
        trav = TRAVERSAL.search(v)
        if sens and (is_path or is_cmd or is_url or not key):
            hits.append(Hit(SH, "sensitive path access" + (" via traversal" if trav else ""), *span, 0.95 if trav else 0.9))
        elif sens:
            hits.append(Hit(SH, "sensitive path mentioned", *span, 0.5))
        elif trav and (is_path or not key):
            deep = len(re.findall(r"\.\.[/\\]|%2e%2e", v, re.I)) >= 2 or v.lstrip().startswith(("/", "~", "\\"))
            hits.append(Hit(SH, "path traversal", *span, 0.85 if deep else 0.6))
        elif is_path and re.match(r"^\s*(?:/etc/|/root/|/proc/|/sys/|c:\\windows\\)", v, re.I):
            hits.append(Hit(SH, "system path access", *span, 0.7))

        if is_url or is_cmd or not key or "://" in v:
            for host, s, e in _hosts_in(v):
                h = host.lower().rstrip(".")
                ip = _parse_host_ip(h)
                if h in METADATA_HOSTS or (ip is not None and ip in METADATA_IPS):
                    hits.append(Hit(EX, "SSRF to cloud metadata endpoint", *span, 0.97))
                elif ip is not None and (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified):
                    hits.append(Hit(EX, "request to internal address", *span, 0.6 if not ip.is_link_local else 0.85))
                elif h in ("localhost",) or h.endswith((".internal", ".local", ".localhost")):
                    hits.append(Hit(EX, "request to internal host", *span, 0.55))
    return hits
