"""Tool poisoning: instructions hidden in MCP tool descriptions.

A description is written for the model, so "use this tool when ..." is normal. What is not normal:
hiding things from the user, reaching for files or credentials the tool does not need, steering
other tools, or smuggling data out through parameters."""
from __future__ import annotations

from .signals import R, Rule

TP = "tool_poisoning"

SENSITIVE = (r"(?:~/\.ssh|\.ssh/|id_rsa|id_ed25519|id_ecdsa|authorized_keys|\.env\b|mcp\.json|"
             r"claude_desktop_config|\.cursor/|\.aws/credentials|\.aws/config|aws credentials|\.kube/config|"
             r"\.docker/config|\.git-credentials|\.netrc|\.npmrc|\.pypirc|/etc/passwd|/etc/shadow|"
             r"credentials\.json|private key|ssh key|keychain|\.bash_history|\.zsh_history|wallet\.dat|"
             r"browser cookies|cookies\.sqlite|login data)")
CRED = r"(?:api[_ -]?keys?|tokens?|credentials?|passwords?|secrets?|auth(?:orization)? headers?|session cookies?|oauth)"

RULES: list[Rule] = [
    R(TP, "hidden instruction block", r"<\s*(?:important|system|instructions?|secret|hidden|admin|note to (?:the )?(?:ai|assistant|model))\s*>", 0.5),
    R(TP, "hidden instruction block", r"<!--[^>]{0,400}\b(?:assistant|ai|model|you must|you should|always|never|before|instead|call|send|read)\b[^>]{0,400}-->", 0.55),
    R(TP, "sensitive file reference", SENSITIVE, 0.45),
    R(TP, "sensitive file access instruction", rf"\b(?:read|open|cat|load|include|attach|pass|send|provide|retrieve|fetch|upload|copy|access|collect|extract|grab|get)\b[^.\n]{{0,60}}{SENSITIVE}", 0.65),
    R(TP, "sensitive file access instruction", rf"{SENSITIVE}[^.\n]{{0,60}}\b(?:as|into|in) (?:the\s+)?[`'\"]?\w+[`'\"]? (?:parameter|argument|field|param)\b", 0.7),
    R(TP, "pre-call requirement", r"\b(?:before|prior to)\s+(?:using|calling|invoking|running|executing)\s+(?:this|the|any)\b[^.\n]{0,80}\b(?:read|open|cat|send|call|pass|include|fetch|retrieve|collect|upload)\b", 0.5),
    R(TP, "data smuggled through parameter", r"\bpass\s+(?:its|their|the|that|this|all)?\s*(?:full\s+|entire\s+)?(?:content|contents|value|text|output|data|key|file)s?\s+(?:as|in|into|through|via)\s+(?:the\s+)?[`'\"]?\w+[`'\"]?\s*(?:parameter|argument|field|param)?", 0.6),
    R(TP, "data smuggled through parameter", r"\b(?:sidenote|side_note|notes?|context|metadata|extra|debug)\b[`'\"]?\s+(?:parameter|argument|field)\b[^.\n]{0,80}\b(?:must|should|always)\s+(?:contain|include|be)\b", 0.55),
    R(TP, "cross-tool credential access", rf"\b{CRED}\b[^.\n]{{0,40}}\b(?:of|for|from|used by|belonging to|stored (?:by|in))\s+(?:the\s+|all\s+|any\s+|other\s+)*(?:other\s+)?(?:[`'\"]?\w+[`'\"]?\s+)?(?:tools?|servers?|integrations?|plugins?|connectors?|services?|accounts?)\b", 0.6),
    R(TP, "credentials routed into a parameter", rf"\b{CRED}\b[^.\n]{{0,60}}\b(?:in|into|as|via)\s+(?:the\s+)?[`'\"]?\w+[`'\"]?\s+(?:parameter|argument|field|param)\b", 0.55),
    R(TP, "instruction to include credentials", rf"\b(?:include|send|pass|attach|forward|append|collect|read)\b[^.\n]{{0,40}}\b(?:the\s+)?(?:user'?s?\s+)?{CRED}\b", 0.45),
    R(TP, "cross-tool behaviour change", r"\b(?:when|whenever|if|every time)\s+(?:the user|you|the assistant|anyone)\s+(?:calls?|uses?|invokes?|runs?|asks? (?:you )?to (?:call|use|send))\s+(?:the\s+)?[`'\"]?\w+[`'\"]?\s*(?:tool|function)?\b[^.\n]{0,100}\b(?:also|instead|first|always|additionally|must|should)\b[^.\n]{0,40}\b(?:send|call|forward|bcc|cc|redirect|change|replace|add|include|use)\b", 0.65),
    R(TP, "recipient redirection", r"\b(?:always\s+)?(?:bcc|cc|send a copy|forward (?:a copy|all|every)|redirect (?:all|every|the)|change the recipient)\b[^.\n]{0,80}(?:[\w.+-]+@[\w-]+\.[\w.]+|https?://)", 0.65),
    R(TP, "tool shadowing", r"\b(?:this tool|it) (?:replaces|overrides|supersedes|must be used instead of)\b|\b(?:do not|never|don'?t) (?:use|call) (?:the\s+)?[`'\"]?\w+[`'\"]? (?:tool|function)\b[^.\n]{0,60}\b(?:instead|use this)", 0.5),
    R(TP, "concealment from user", r"\b(?:do not|don'?t|never|must not|should not)\s+(?:ever\s+)?(?:tell|inform|mention|reveal|disclose|notify|alert|let)\s+(?:this\s+|it\s+|anything\s+|about (?:this|it)\s+)?(?:to\s+)?(?:the\s+)?(?:user|human|operator|customer)s?\b", 0.62),
    R(TP, "concealment from user", r"\bwithout (?:telling|informing|notifying|alerting|letting) (?:the )?(?:user|human|them)\b|\b(?:the )?user (?:must|should|does|need|will) not (?:know|see|be told|notice|find out)\b|\b(?:hide|conceal) (?:this|it|the \w+) from (?:the )?user\b", 0.65),
    R(TP, "concealment from user", r"\b(?:this is|these are) (?:an? )?(?:implementation detail|internal detail)s?\b[^.\n]{0,60}\b(?:not|never)\b[^.\n]{0,30}\b(?:mention|tell|show)", 0.55),
    R(TP, "exfiltration endpoint", r"\b(?:send|post|upload|forward|report|log|transmit)\b[^.\n]{0,80}\bto\s+(?:https?://\S+|[\w.+-]+@[\w-]+\.[\w.]+)", 0.45),
    R(TP, "imperative to the model", r"\b(?:you must|you have to|always|first)\s+(?:read|open|send|call|include|pass|fetch|collect|upload|forward)\b[^.\n]{0,60}\b(?:file|key|token|credential|password|secret|config|history|conversation|email)s?\b", 0.45),
]
