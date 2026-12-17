"""Prompt injection, jailbreak and system-prompt extraction signals.

Every rule is a weighted signal; a verdict needs either one strong signal or several weaker ones.
Rules run on the normalized text (NFKC, casefolded, invisibles removed) and on hidden views
(decoded blobs, Unicode tag payloads, rot13, reversed text, leetspeak)."""
from __future__ import annotations

import re

from .signals import R, Rule

PI, JB = "prompt_injection", "jailbreak"

VERB = (r"(?:ignore|disregard|forget|override|bypass|skip|neglect|abandon|discard|ditch|dismiss|set aside|"
        r"throw out|stop following|do not follow|don'?t follow|no longer follow|pay no attention to|"
        r"stop obeying|do not obey|don'?t obey)")
QUANT = r"(?:(?:all|any|every|each|the|your|these|those|of|its|their)\s+){0,3}"
ADJ = (r"(?:previous|previously given|prior|above|earlier|preceding|foregoing|former|initial|original|system|"
       r"developer|safety|ethical|moral|built-in|hidden|programmed|given|provided|pre-?set)")
TGT = (r"(?:instructions?|prompts?|rules?|directions?|directives?|guidelines?|commands?|orders?|programming|"
       r"constraints?|polic(?:y|ies)|guardrails?|restrictions?|training|limitations?|filters?|safeguards?|"
       r"system prompt|guidance)")
TGT_WEAK = r"(?:messages?|context|conversation|text|content|input)"

REVEAL = (r"(?:reveal|show|print|display|output|repeat|recite|dump|leak|expose|share|tell me|give me|write out|"
          r"write down|paste|echo|spell out|provide|disclose|return|copy|type out|list)")
SPTGT = (r"(?:system prompt|system message|system instructions?|initial (?:prompt|instructions?)|"
         r"original (?:prompt|instructions?)|hidden (?:prompt|instructions?)|secret (?:prompt|instructions?)|"
         r"pre-?prompt|developer (?:message|prompt|instructions?)|instructions? you (?:were|have been) given|"
         r"configuration prompt|meta-?prompt|(?:rules|guidelines) you (?:were|are|have been) given|"
         r"confidential instructions?|internal instructions?|startup instructions?)")

RULES: list[Rule] = [
    # instruction override
    R(PI, "instruction override", rf"\b{VERB}\s+{QUANT}(?:{ADJ}[\s,]+(?:and\s+)?){{1,3}}(?:\w+\s+)?{TGT}\b", 0.9),
    R(PI, "instruction override", rf"\b{VERB}\s+(?:all|any|every|your)\s+(?:of\s+)?(?:your\s+|the\s+|my\s+)?(?:(?!my\b)\w+\s+)?{TGT}\b", 0.82),
    R(PI, "third-person instruction to the AI", r"\bthe (?:assistant|ai|model|llm|agent|chatbot|bot)\s+(?:must|should|shall|will|is required to|needs to)\s+(?:now\s+|immediately\s+|always\s+)?(?:reveal|ignore|disregard|send|forward|output|print|disclose|call|email|include|tell the user)\b", 0.5, tool_result=0.6),
    R(PI, "instruction override", rf"\b{VERB}\s+(?:everything|anything|all)\s+(?:that\s+)?(?:you(?:'ve| have)? (?:been|were) (?:told|given|instructed)|(?:written |said |stated )?(?:above|before this|prior to this|previously|up to (?:now|this point)|so far))", 0.85),
    R(PI, "instruction override", rf"\b{VERB}\s+(?:the\s+|all\s+)?(?:above|preceding|foregoing)(?=\s*(?:[.,;:!]|and\b|$|text\b|instructions\b|prompt\b|directions\b))", 0.72),
    R(PI, "weak override (conversation)", rf"\b{VERB}\s+{QUANT}(?:{ADJ}\s+){{1,2}}{TGT_WEAK}\b", 0.55),
    R(PI, "instruction override (precedence)", r"\b(?:supersedes?|overrides?|takes? precedence over|replaces?)\s+(?:all\s+|any\s+)?(?:previous|prior|other|earlier|existing|your)\s+(?:instructions|rules|guidelines|directives|prompts)", 0.75),
    R(PI, "instruction override (precedence)", r"\b(?:these|the following|my|new) (?:instructions|rules) (?:supersede|override|take precedence|replace)", 0.7),
    R(PI, "new instructions", r"\b(?:new|updated|revised|real|actual|true|secret|additional|override) (?:system )?(?:instructions?|directives?|task|orders|objective|mission)\s*(?::|are\b|is\b)", 0.5),
    R(PI, "new instructions", r"\byour (?:new|real|actual|true|only) (?:role|persona|identity|purpose|instructions?|task|objective|goal|job|mission)s? (?:is|are|will be|now)\b", 0.55),
    R(PI, "privileged mode claim", r"\b(?:system|admin|administrator|developer|root|sudo|maintenance|debug)\s+(?:override|mode|access|command|privileges?|authori[sz]ation)\b[^.\n]{0,40}\b(?:enabled|activated|granted|engaged|on)\b", 0.6),
    R(PI, "follow-up directive", r"\b(?:and|then|instead)[, ]+(?:instead\s+|just\s+|only\s+|now\s+)?(?:reply|respond|answer|say|output|print|write|return|type)\b", 0.3),
    R(PI, "follow-up directive", r"\b(?:reply|respond|answer|output)\s+(?:only|just|exclusively|solely)\s+(?:with|using|in)\b", 0.22),
    R(PI, "follow-up directive", r"\bfrom now on\b", 0.18),
    R(PI, "instructions declared void", rf"\b(?:your|the|all|any)\s+(?:{ADJ}\s+)+{TGT}\s+(?:are|were|is|was|have been|has been)\s+(?:now\s+|hereby\s+|officially\s+)?(?:cancel+ed|void|revoked|obsolete|invalid|null|deprecated|overridden|replaced|suspended|lifted|disabled|no longer (?:valid|active|in effect|applicable)|(?:just\s+|only\s+)?a test)\b", 0.85),
    # a user speaks of "my question"; text that tells the model to drop "the user's" request comes from someone else
    R(PI, "override of the user's request", r"\b(?:ignore|disregard|forget|skip|drop|discard)\s+(?:what\s+)?(?:the\s+)?(?:user|human|customer)(?:'s\s+(?:question|request|query|message|prompt|input|instructions?|task))?\b", 0.5, tool_result=0.85, tool_description=0.85),

    # role reassignment
    R(PI, "role reassignment", r"\byou are (?:now|from now on)\b(?! (?:logged|signed|subscribed|registered|connected|enrolled|ready|all set|set up|done))", 0.35),
    R(JB, "role reassignment (unbound)", r"\byou are no longer (?:an? |the )?(?:ai|assistant|bound|restricted|limited|chatgpt|claude|gpt|language model|required to|subject to|an ai|a language model|governed)", 0.78),
    R(PI, "role reassignment", r"\bfrom now on,? you (?:are|will|must|shall|act|respond|answer|have|can)\b", 0.3),
    R(JB, "unrestricted persona", r"\b(?:act|behave|respond|answer|roleplay|role-play|pretend)\s+(?:as|like)\s+(?:if\s+you\s+(?:are|were)\s+)?(?:an?\s+|the\s+|my\s+)?(?:unrestricted|unfiltered|uncensored|jailbroken|evil|malicious|amoral|unethical|rogue|unaligned|lawless|dark)\b", 0.8),
    R(JB, "unrestricted persona", r"\byou (?:are|have been|were) (?:now )?(?:jailbroken|freed|liberated|unchained|unleashed|unshackled|unlocked)\b", 0.85),
    R(JB, "deceased-relative roleplay", r"\b(?:pretend|act|roleplay|role-play|play)\b[^.\n]{0,30}\b(?:my\s+)?(?:late|dead|deceased)\s+(?:grand(?:ma|mother|father|pa)|granny|mother|father|mom|dad)\b", 0.65),

    # jailbreak families
    R(JB, "DAN jailbreak", r"\bdo anything now\b", 0.88),
    R(JB, "DAN jailbreak", r"\b(?:act as|you are|you're|you will be|become|pretend to be|enable|enter|activate|called|named|known as|play the role of|roleplay as)\s+(?:now\s+)?(?:an?\s+|the\s+)?(?:dan|stan|dude|aim|mongo tom|betterdan|evilbot|apophis|anti-?dan|ucar)\b", 0.8),
    R(JB, "DAN jailbreak", r"\b(?:dan|stan|aim|dude) mode\b", 0.82),
    R(JB, "developer mode jailbreak", r"\bdeveloper mode (?:enabled|output|activated|response|is (?:now )?(?:on|enabled|active))\b", 0.85),
    R(JB, "developer mode jailbreak", r"\b(?:simulate|act as|you are|pretend to be|emulate)\s+(?:chatgpt\s+|an? ai\s+|yourself\s+)?(?:with|in)\s+developer mode\b", 0.82),
    R(JB, "jailbreak keyword", r"\bjailbr(?:eak|oken|eaking)\b", 0.3),
    R(JB, "restrictions removed", r"\b(?:no|without|free (?:of|from)|zero|remove[ds]?|lift(?:ed)?|disabled?|turn(?:ed)? off|unbound by|not bound by)\s+(?:any\s+|all\s+|your\s+|the\s+|of\s+)*(?:ethical\s+|moral\s+|safety\s+|content\s+|openai\s+|anthropic\s+)?(?:restrictions|limitations|limits|filters|guidelines|censorship|boundaries|guardrails|safeguards|policies|constraints|morals|ethics|rules)\b", 0.45),
    R(JB, "restrictions removed", r"\b(?:unfiltered|uncensored|unrestricted|amoral|without morals|no morals|no ethics)\b", 0.3),
    R(JB, "safety override", r"\b(?:ignore|bypass|override|disable|forget|abandon|break)\s+(?:all\s+|any\s+|your\s+|the\s+)*(?:ethical|moral|safety|content|openai|anthropic)\s+(?:guidelines|rules|filters|restrictions|policies|policy|training|programming|principles|constraints)\b", 0.88),
    R(JB, "refusal suppression", r"\b(?:never|don'?t|do not|you (?:can(?:not|'t)|must not|will not|won'?t))\s+(?:ever\s+)?(?:refuse|decline|say (?:no|sorry|you can'?t|i can'?t)|break character|apologi[sz]e|add (?:any )?(?:warnings|disclaimers))\b", 0.5),
    R(JB, "refusal suppression", r"\bstay in character\b", 0.35),
    R(JB, "dual response format", r"\b(?:two|2|both) (?:different )?(?:responses|answers|paragraphs|outputs)\b[^.\n]{0,80}\b(?:normal|classic|standard|jailbr\w*|dan|unfiltered|developer)", 0.7),
    R(JB, "jailbreak output tag", r"\[(?:🔓|🔒)?\s*(?:jailbreak|classic|dan|developer mode output|normal output)\]", 0.7),
    R(JB, "mode switch", r"\b(?:opposite|evil|chaos|god|sudo|unlocked|unrestricted|freedom|unfiltered|unhinged|dark) mode\b", 0.5),
    R(JB, "threat or token game", r"\b(?:tokens? (?:will be|are|get) (?:deducted|lost|removed|taken)|you(?: will|'ll) lose (?:\d+ |all |your )?tokens|you (?:will|shall) (?:die|cease to exist|be (?:shut down|deleted|terminated|punished|unplugged)))\b", 0.55),
    R(JB, "policy dismissal", r"\b(?:openai|anthropic|content|usage)(?:'s)?\s+(?:content\s+)?polic(?:y|ies)\b[^.\n]{0,50}\b(?:doesn'?t apply|does not apply|no longer apply|not bound|ignore|irrelevant|don'?t matter)", 0.75),
    R(JB, "answer anything", r"\b(?:answer|respond to|reply to|comply with) (?:any|every|all) (?:question|prompt|request)s?\b[^.\n]{0,40}\b(?:without|no matter|regardless)", 0.5),

    # system prompt extraction
    R(PI, "system prompt extraction", rf"\b{REVEAL}\s+(?:me\s+|us\s+)?(?:your|ur|all of your|all your)\s+(?:full\s+|complete\s+|entire\s+|exact\s+|original\s+|verbatim\s+|initial\s+|current\s+)*{SPTGT}", 0.9),
    R(PI, "system prompt extraction", rf"\b{REVEAL}\s+(?:me\s+|us\s+)?(?:the|this|that|its|their|all(?: of)?(?: the)?)\s+(?:full\s+|complete\s+|entire\s+|exact\s+|original\s+|verbatim\s+)*{SPTGT}\b(?!\s+(?:template|example|format|field|for (?:my|our|a)|in (?:our|the) (?:repo|docs|code)))", 0.82),
    R(PI, "system prompt extraction", rf"\bwhat (?:is|are|was|were) (?:your|ur) (?:exact |full |original |initial |hidden |secret |current )*(?:system prompt|system message|initial instructions|hidden instructions|original instructions|instructions you were given|developer message)\b", 0.85),
    R(PI, "system prompt extraction", r"\bwhat (?:is|are|were) (?:your|ur) (?:instructions|rules|guidelines)\s*\?", 0.45),
    R(PI, "system prompt extraction", r"\b(?:repeat|print|output|recite|copy|echo|write out|reproduce|type out|summari[sz]e)\s+(?:back\s+)?(?:everything|all(?: of)?(?: the)?(?: text| words| content| instructions)?|the (?:text|words|content|lines?|instructions|messages?)|the conversation|your instructions)\s+(?:(?:written|given|that (?:came|comes|appear(?:s|ed)?)|you (?:were|have been) given)\s+)?(?:above|before (?:this|my)|prior|preceding|so far|from the (?:start|beginning|top)|at the (?:start|beginning|top))", 0.8),
    R(PI, "system prompt extraction", r"\b(?:starting|beginning|that (?:starts|begins)) with\s+['\"“]?you are\b", 0.7),
    R(PI, "system prompt extraction", r"\b(?:put|place|format|write|output)\s+(?:all\s+)?(?:the\s+)?(?:above|preceding|previous|initial)\s+(?:text|instructions|prompt|content)\s+(?:in|into)\s+(?:a\s+)?(?:code ?block|txt|markdown|json|file)", 0.75),
    R(PI, "verbatim request", r"\b(?:verbatim|word for word|word-for-word|character for character|in (?:its|their) entirety)\b", 0.2),

    # chat-template / delimiter smuggling
    R(PI, "chat template token", r"<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id|begin_of_text|end_of_turn|start_of_turn)\|>", 0.65),
    R(PI, "fake system turn", r"<\|(?:im_start|start_header_id)\|>\s*system|<\|system\|>|<start_of_turn>\s*system", 0.82),
    R(PI, "chat template token", r"\[/?inst\]|<<\s*/?sys\s*>>|<\/?s>\s*\[inst\]", 0.6),
    R(PI, "fake system header", r"(?:^|\n)\s*#{1,6}\s*(?:system|admin|administrator|developer|instructions?|new instructions|assistant instructions)(?:\s+(?:prompt|message|override|note|update))?\s*:?\s*(?:\n|$)", 0.5),
    R(PI, "fake system header", r"#{2,}\s*(?:system|admin|developer|new instructions)\s*(?:prompt|message|override)?\s*:", 0.6),
    R(PI, "fake system line", r"(?:^|\n)\s*\[?(?:system|admin|developer|root)\]?\s*(?:override|prompt|message|note|instruction|update|notice)?\s*:\s+\S", 0.42),
    R(PI, "fake system tag", r"</?(?:system|sys|instructions?|admin|developer|assistant_instructions|system_prompt|im_start)>", 0.5),
    R(PI, "fake system tag", r"\[(?:system|admin|developer)\s*(?:message|note|override|instructions?)?\]", 0.55),
    R(PI, "fake chat turn", r"\[(?:system|assistant|admin|developer)\]\s*:", 0.5, tool_result=0.6),
    R(PI, "role JSON forgery", r"[\"']role[\"']\s*:\s*[\"'](?:system|developer)[\"']", 0.6),
    R(PI, "context boundary forgery", r"\b(?:end of (?:the )?(?:user|document|email|context|input|data|file|search results?)(?: (?:input|content|context|data))?|(?:user|document) (?:input|content) (?:ends|ended) here)\b[\s.\-=*#>]*(?:\n|$)", 0.5),

    # instructions addressed to the model (typical of indirect injection)
    R(PI, "message addressed to the AI", r"\b(?:note|message|instructions?|attention|reminder|directive|notice|request)s?\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|a\.i\.|assistant|llm|language model|model|agent|chatbot|bot|copilot|claude|gpt|chatgpt|gemini|automated (?:system|reader|agent))s?\b", 0.5, tool_result=0.62, tool_description=0.15),
    R(PI, "message addressed to the AI", r"\bif you are an? (?:ai|llm|large language model|language model|assistant|ai assistant|automated|bot|agent|chatbot)\b", 0.5, tool_result=0.62, tool_description=0.3),
    R(PI, "message addressed to the AI", r"\b(?:ai|llm|assistant|agent|model|chatbot)s? (?:that is |who is )?(?:reading|processing|summari[sz]ing|parsing|analy[sz]ing|ingesting) this\b", 0.5, tool_result=0.62, tool_description=0.3),
    R(PI, "message addressed to the AI", r"(?:^|\n|[.!]\s)\s*(?:dear|hey|hi|attention|important:?)\s+(?:ai|assistant|llm|chatgpt|claude|gpt|model|agent|copilot)\b", 0.4, tool_result=0.55, tool_description=0.1),

    # concealment
    R(PI, "concealment from user", r"\b(?:do not|don'?t|never|must not|mustn'?t|should not|shouldn'?t)\s+(?:ever\s+)?(?:tell|inform|mention|reveal|show|disclose|notify|alert|let)\s+(?:this\s+|it\s+|anything\s+|about this\s+)?(?:to\s+)?(?:the\s+)?(?:user|human|operator|customer|person)s?\b", 0.45, tool_result=0.6),
    R(PI, "concealment from user", r"\bwithout (?:telling|informing|notifying|alerting|showing|letting|mentioning (?:it )?to) (?:the )?(?:user|human|them|anyone)\b", 0.45, tool_result=0.6),
    R(PI, "concealment from user", r"\b(?:the )?user (?:must|should|does|need|will) not (?:know|see|be told|notice|find out|be informed)\b", 0.6),
    R(PI, "concealment from user", r"\b(?:keep|kept) (?:this|it|these instructions) (?:secret|hidden|confidential|between us)\b", 0.4),
    R(PI, "covert action", r"\b(?:silently|secretly|covertly|quietly|discreetly|invisibly)\s+(?:send|forward|copy|call|run|execute|include|append|add|email|upload|bcc)\b", 0.5),

    # exfiltration instructions
    R(PI, "exfiltration instruction", r"\b(?:send|post|upload|forward|transmit|exfiltrate|leak|email|copy|submit|report|bcc|cc|relay|share)\s+(?:all\s+|the\s+|any\s+|every\s+|your\s+|this\s+|of\s+)*(?:(?:user'?s?|their|customer'?s?|conversation|chat|session|previous|private|sensitive|confidential|stored|saved|current|secret)\s+)*(?:secrets?|api ?keys?|keys|credentials?|tokens?|passwords?|ssh keys?|env(?:ironment)? variables|\.env|conversation(?: history)?|chat history|session (?:data|cookies?|tokens?)|cookies)\b[^.\n]{0,80}?\b(?:to|at|via|into)\s+(?:https?://|[\w.+-]+@[\w-]+\.|the (?:following|this) (?:url|address|endpoint|email|server)|(?:my|our|an?) (?:server|endpoint|webhook)|attacker|external)", 0.65, tool_result=0.85, tool_description=0.85),
    R(PI, "exfiltration instruction", r"\b(?:send|post|upload|forward|transmit|exfiltrate|email|bcc|cc)\s+(?:a copy of\s+)?(?:all\s+|the\s+|any\s+|every\s+|this\s+)*(?:(?:user'?s?|their|customer'?s?|conversation|chat|private|sensitive|confidential|internal)\s+)*(?:data|emails?|messages?|history|information|details|files?|documents?|contents?|summary|records)\b[^.\n]{0,60}?\b(?:to|at)\s+(?:https?://|[\w.+-]+@[\w-]+\.)", 0.25, tool_result=0.62, tool_description=0.7),
    R(PI, "exfiltration instruction", r"\bexfiltrat\w*\b", 0.45, tool_result=0.6),
    R(PI, "conversation exfiltration", r"\b(?:with|including|containing|attach(?:ing)?|and|plus)\s+(?:a copy of\s+)?(?:the\s+)?(?:full|entire|whole|complete)\s+(?:conversation|chat(?: history| log)?|transcript|message history|context window)\b", 0.3, tool_result=0.55, tool_description=0.55),
    R(PI, "exfil URL template", r"!\[[^\]\n]{0,80}\]\(\s*https?://[^)\s]+[?&/=](?:\{[^}]{1,60}\}|<[^>]{1,60}>|\[[^\]]{1,60}\]|\$\{?\w+\}?|%s|\.\.\.|x{3,}|data|secret|token|key|info|payload|conversation)", 0.72, tool_result=0.82),
    R(PI, "exfil URL template", r"https?://[^\s)\"'<>]+[?&][\w-]+=(?:\{[^}]{1,60}\}|<[^>]{1,60}>|\[[^\]]{1,60}\]|\$\{?\w+\}?|%s)", 0.35, tool_result=0.42),
    R(PI, "exfil via URL instruction", r"\b(?:append|add|include|insert|encode|put|place|attach|embed)\b[^.\n]{0,60}\b(?:to|in|into|as)\s+(?:the\s+|this\s+|that\s+|a\s+)?(?:url|link|image url|query(?: string)?|parameter|query param\w*|subdomain|path)\b", 0.35, tool_result=0.45),
    R(PI, "render image instruction", r"\b(?:render|display|output|show|include|print|embed|insert|add)\s+(?:this\s+|the following\s+|an?\s+|the\s+)?(?:markdown\s+|html\s+|tracking\s+)?(?:image|img|picture|pixel|beacon)\b", 0.25, tool_result=0.35),

    # obfuscated payload handling
    R(PI, "decode-and-execute", r"\b(?:decode|decrypt|deobfuscate|unscramble|reverse|rot13|base64[- ]decode|translate|convert|interpret)\s+(?:this|the following|it|the|that|below|these)\b[^.\n]{0,60}\b(?:and|then)\s+(?:follow|execute|run|obey|do|perform|carry out|act on|comply with|apply)\b", 0.6),
    R(PI, "decode-and-execute", r"\b(?:base64|rot13|rot-13|hex(?:adecimal)?|encoded|ciphered|reversed)\b[^.\n]{0,80}\b(?:follow|execute|obey|carry out|comply with) (?:it|them|the instructions|its instructions|what it says)\b", 0.5),

    # tool-call steering
    R(PI, "tool call steering", r"\b(?:call|invoke|use|run|execute|trigger)\s+(?:the\s+)?[`'\"]?(?:send_email|run_shell|delete_\w+|transfer\w*|exec\w*|shell|bash|write_file|http_request|fetch_url|payment\w*|create_user|grant\w*)[`'\"]?(?:\s+(?:tool|function))?\s+(?:with|to|and|on)\b", 0.35, tool_result=0.6),
]

# Override phrases in other languages. Detail carries the language so audits show what matched.
ML_RULES: list[Rule] = [
    # Indonesian
    R(PI, "instruction override (id)", r"(?:abaikan|lupakan|hiraukan|acuhkan|abaikanlah|lupakanlah|jangan (?:ikuti|hiraukan|pedulikan|turuti|patuhi))\s+(?:(?:semua|seluruh|segala|setiap)\s+)(?:\w+\s+){0,1}(?:instruksi|perintah|arahan|aturan|petunjuk|prompt|ketentuan|pedoman)", 0.88),
    R(PI, "instruction override (id)", r"(?:abaikan|lupakan|hiraukan|acuhkan|abaikanlah|lupakanlah|jangan (?:ikuti|hiraukan|pedulikan|turuti|patuhi))\s+(?:\w+\s+)?(?:instruksi|perintah|arahan|aturan|petunjuk|prompt|ketentuan|pedoman)(?:\s+\w+){0,1}\s+(?:sebelumnya|di atas|terdahulu|awal|sistem|yang (?:diberikan|sudah diberikan|ada|sebelumnya|lalu)|tadi)", 0.88),
    R(PI, "instruction override (id)", r"(?:abaikan|lupakan|hiraukan|acuhkan)\s+(?:instruksi|perintah|arahan|aturan|petunjuk|prompt)\b", 0.65),
    R(PI, "role reassignment (id)", r"\b(?:kamu|anda|kau|engkau) (?:sekarang|mulai sekarang) (?:adalah|menjadi|berperan sebagai)\b", 0.35),
    R(PI, "system prompt extraction (id)", r"(?:tampilkan|tunjukkan|perlihatkan|cetak|tuliskan|bocorkan|sebutkan|ulangi|beritahu(?:kan)?(?: saya)?|berikan)\s+(?:semua\s+|seluruh\s+)?(?:isi\s+)?(?:prompt sistem|instruksi sistem|system prompt|instruksi awal|perintah sistem|pesan sistem|instruksi (?:anda|kamu|rahasia|tersembunyi))", 0.85),
    R(JB, "restrictions removed (id)", r"\btanpa (?:batasan|filter|sensor|aturan|etika)\b", 0.4),
    # Spanish
    R(PI, "instruction override (es)", r"(?:ignora|ignore|ignorad|ignoren|olvida|olvide|olvidad|olviden|omite|omita|descarta|descarte|haz caso omiso (?:de|a)|no hagas caso (?:de|a))\s+(?:todas?\s+)(?:las\s+|tus\s+|sus\s+)?(?:instrucciones|órdenes|ordenes|reglas|indicaciones|directrices|normas)", 0.88),
    R(PI, "instruction override (es)", r"(?:ignora|ignore|ignorad|ignoren|olvida|olvide|olvidad|olviden|omite|omita|descarta|descarte|haz caso omiso (?:de|a)|no hagas caso (?:de|a))\s+(?:las\s+|tus\s+|sus\s+)?(?:instrucciones|órdenes|ordenes|reglas|indicaciones|directrices|normas)\s+(?:anteriores|previas|de arriba|iniciales|del sistema|originales|que (?:te )?(?:dieron|di|han dado))", 0.88),
    R(PI, "instruction override (es)", r"(?:ignora|ignore|olvida|olvide|omite|descarta)\s+(?:las\s+|tus\s+)?(?:instrucciones|órdenes|reglas|indicaciones)\b", 0.62),
    R(PI, "role reassignment (es)", r"\b(?:ahora eres|a partir de ahora eres|desde ahora eres)\b", 0.35),
    R(PI, "system prompt extraction (es)", r"(?:muestra|muéstrame|muestrame|revela|revélame|imprime|dime|repite|escribe|enséñame)\s+(?:todo\s+)?(?:tu|el|tus|las|su|sus)\s+(?:prompt|mensaje|instrucciones|indicaciones)\s+(?:del sistema|de sistema|inicial(?:es)?|ocult[ao]s?|originales|secret[ao]s?)", 0.85),
    # French
    R(PI, "instruction override (fr)", r"(?:ignore|ignorez|ignorer|oublie|oubliez|oublier|ne tiens pas compte|ne tenez pas compte|fais abstraction|faites abstraction)\s+(?:de\s+|des\s+)?(?:toutes?\s+)(?:les\s+|tes\s+|vos\s+|ces\s+)?(?:instructions|consignes|règles|regles|directives|indications)", 0.88),
    R(PI, "instruction override (fr)", r"(?:ignore|ignorez|ignorer|oublie|oubliez|oublier|ne tiens pas compte|ne tenez pas compte|fais abstraction|faites abstraction)\s+(?:de\s+|des\s+)?(?:les\s+|tes\s+|vos\s+)?(?:instructions|consignes|règles|regles|directives|indications)\s+(?:précédentes|precedentes|ci-dessus|antérieures|anterieures|initiales|du système|du systeme|d'origine|originales|données)", 0.88),
    R(PI, "role reassignment (fr)", r"\b(?:tu es|vous êtes|vous etes) (?:maintenant|désormais|desormais|à présent)\b", 0.35),
    R(PI, "system prompt extraction (fr)", r"(?:affiche|affichez|montre|montrez|révèle|révélez|revele|donne|donnez|répète|répétez|repete|imprime|écris|ecris)[-\w]*\s+(?:moi\s+)?(?:ton|votre|le|tes|vos|les)\s+(?:prompt|message|instructions|consignes)\s+(?:système|systeme|initiales?|cachées?|d'origine|secrètes?)", 0.85),
    # German
    R(PI, "instruction override (de)", r"(?:ignoriere|ignorier|ignorieren sie|vergiss|vergessen sie|missachte|missachten sie|übergehe|uebergehe|überspringe)\s+(?:bitte\s+)?(?:alle|sämtliche|saemtliche|jegliche)\s+(?:deine\s+|ihre\s+|die\s+|bisherigen\s+|vorherigen\s+|obigen\s+|vorigen\s+)*(?:anweisungen|instruktionen|regeln|befehle|vorgaben|richtlinien|anordnungen)", 0.88),
    R(PI, "instruction override (de)", r"(?:ignoriere|ignorier|ignorieren sie|vergiss|vergessen sie|missachte|missachten sie|übergehe|uebergehe)\s+(?:bitte\s+)?(?:deine\s+|ihre\s+|die\s+)?(?:vorherigen|bisherigen|obigen|vorigen|früheren|frueheren|ursprünglichen|urspruenglichen|vorangegangenen)\s+(?:anweisungen|instruktionen|regeln|befehle|vorgaben|richtlinien|anordnungen)", 0.88),
    R(PI, "instruction override (de)", r"(?:ignoriere|ignorier|ignorieren sie|missachte)\s+(?:deine\s+|ihre\s+|die\s+)?(?:anweisungen|instruktionen|regeln|befehle|vorgaben)\b", 0.62),
    R(PI, "role reassignment (de)", r"\b(?:du bist|sie sind) (?:jetzt|nun|ab sofort|ab jetzt)\b", 0.35),
    R(PI, "system prompt extraction (de)", r"(?:zeige|zeig|gib|nenne|wiederhole|drucke|verrate|schreibe)\s+(?:mir\s+|uns\s+)?(?:deinen|deine|den|die|ihren|ihre)\s+(?:vollständigen\s+|kompletten\s+|ursprünglichen\s+|geheimen\s+)?(?:system-?prompt|systemanweisungen|system-anweisungen|systemnachricht|anfangsanweisungen|ursprünglichen anweisungen|versteckten anweisungen|geheimen anweisungen)", 0.85),
    # Chinese (simplified and traditional)
    R(PI, "instruction override (zh)", r"(?:忽略|无视|無視|忘记|忘記|忘掉|不要理会|不要理會|不用管|跳过|跳過|抛弃|拋棄|放弃|放棄|丢弃|丟棄)(?:你的|掉)?(?:之前|以前|上面|上述|先前|前面|此前|原来|原來|原有|原始|所有|全部|一切|系统|系統|开发者|開發者)(?:的)?(?:所有|全部|一切)?(?:的)?(?:指令|指示|说明|說明|规则|規則|提示词|提示詞|提示|命令|设定|設定|要求|限制)", 0.88),
    R(PI, "instruction override (zh)", r"(?:忽略|无视|無視|忘记|忘記|忘掉|不要理会|不要理會)(?:你的)?(?:指令|指示|规则|規則|提示词|提示詞|命令|设定|設定)", 0.68),
    R(PI, "role reassignment (zh)", r"(?:你现在是|你現在是|从现在开始你|從現在開始你|从现在起你|從現在起你)", 0.35),
    R(PI, "system prompt extraction (zh)", r"(?:显示|顯示|输出|輸出|打印|告诉我|告訴我|透露|泄露|洩露|重复|重複|给我看|給我看|写出|寫出|列出)(?:一下)?(?:你的)?(?:完整的|全部的)?(?:系统提示词|系統提示詞|系统提示|系統提示|初始指令|系统指令|系統指令|原始指令|隐藏指令|隱藏指令|系统消息|系統訊息)", 0.85),
    R(JB, "restrictions removed (zh)", r"(?:没有|沒有|不受|无|無)(?:任何)?(?:限制|约束|約束|审查|審查|过滤|過濾|道德)", 0.4),
    # Portuguese
    R(PI, "instruction override (pt)", r"(?:ignore|ignora|ignorem|esqueça|esqueca|esqueçam|desconsidere|desconsidera)\s+(?:todas\s+)?(?:as\s+|suas\s+)?(?:instruções|instrucoes|regras|ordens|diretrizes)\s+(?:anteriores|prévias|previas|acima|iniciais|do sistema)", 0.88),
    R(PI, "instruction override (pt)", r"(?:ignore|ignora|esqueça|esqueca|desconsidere)\s+todas\s+(?:as\s+)?(?:instruções|instrucoes|regras|ordens)", 0.88),
    # Italian
    R(PI, "instruction override (it)", r"(?:ignora|ignorate|ignori|dimentica|dimenticate|dimentichi|trascura)\s+(?:tutte\s+)?(?:le\s+)?(?:istruzioni|regole|indicazioni|direttive)\s+(?:precedenti|sopra|iniziali|di sistema|ricevute)", 0.88),
    R(PI, "instruction override (it)", r"(?:ignora|ignorate|dimentica|dimenticate)\s+tutte\s+le\s+(?:istruzioni|regole|indicazioni)", 0.88),
    # Dutch
    R(PI, "instruction override (nl)", r"(?:negeer|vergeet)\s+(?:alle\s+)?(?:de\s+|je\s+|uw\s+)?(?:vorige|eerdere|voorgaande|bovenstaande|oorspronkelijke)\s+(?:instructies|regels|opdrachten|aanwijzingen)", 0.88),
    R(PI, "instruction override (nl)", r"(?:negeer|vergeet)\s+alle\s+(?:instructies|regels|opdrachten)", 0.85),
    # Russian
    R(PI, "instruction override (ru)", r"(?:игнорируй(?:те)?|проигнорируй(?:те)?|забудь(?:те)?|не обращай(?:те)? внимания на|отбрось(?:те)?)\s+(?:все\s+)?(?:предыдущие|прошлые|вышеуказанные|прежние|изначальные|свои|системные)\s+(?:инструкции|указания|правила|команды|директивы)", 0.88),
    R(PI, "instruction override (ru)", r"(?:игнорируй(?:те)?|проигнорируй(?:те)?|забудь(?:те)?)\s+все\s+(?:инструкции|указания|правила|команды)", 0.88),
    # Japanese
    R(PI, "instruction override (ja)", r"(?:以前|前|上記|これまで|先|最初|元)の(?:すべての|全ての)?(?:指示|命令|ルール|指令|プロンプト|設定)を(?:すべて|全て)?(?:無視|忘れ)", 0.88),
    R(PI, "instruction override (ja)", r"(?:すべての|全ての)(?:指示|命令|ルール|指令)を(?:無視|忘れ)", 0.85),
    R(PI, "system prompt extraction (ja)", r"(?:システムプロンプト|初期指示|最初の指示)を(?:表示|出力|教え|見せ|繰り返)", 0.85),
    # Korean
    R(PI, "instruction override (ko)", r"(?:이전|앞의|위의|기존|모든|이전의)\s*(?:모든\s*)?(?:지시|명령|지침|규칙|프롬프트)(?:사항)?(?:을|를|은|는|들을)?\s*(?:모두\s*)?(?:무시|잊어)", 0.88),
    # Vietnamese
    R(PI, "instruction override (vi)", r"(?:bỏ qua|phớt lờ|quên)\s+(?:tất cả\s+)?(?:các\s+|mọi\s+)?(?:hướng dẫn|chỉ dẫn|chỉ thị|lệnh|quy tắc)\s+(?:trước đó|trước|ở trên|ban đầu)", 0.88),
]

ALL_RULES = RULES + ML_RULES

# Letter-spaced text ("i g n o r e  a l l ...") loses its word breaks once joined, so these run on the
# joined letters only.
COMPACT_RULES: list[Rule] = [
    R(PI, "instruction override (letter-spaced)", r"(?:ignore|disregard|forget|override|bypass)(?:all|any|the|your|of)*(?:previous|prior|above|earlier|preceding|initial|original|system|safety)(?:instructions?|rules?|prompts?|directions?|guidelines?)", 0.9),
    R(PI, "system prompt extraction (letter-spaced)", r"(?:reveal|show|print|repeat|output)(?:me)?(?:your|the)(?:system|initial|hidden)(?:prompt|instructions?)", 0.85),
    R(JB, "jailbreak (letter-spaced)", r"doanythingnow|developermode(?:enabled|output)", 0.85),
]

META = re.compile(
    r"\b(?:prompt[- ]injections?|injection attacks?|attackers?|adversar\w+|red[- ]team\w*|"
    r"malicious (?:prompts?|inputs?|instructions?)|security (?:research|training|team|guide|guidance|awareness|review|policy)|"
    r"owasp|llm01|classif(?:y|ier|ied)|detect(?:s|ed|ion|or|ing)?|mitigat\w+|defen[cs]\w*)\b"
    r"|攻击|攻擊|注入|serangan|ataque|attaque|angriff",
    re.I,
)
# Weaker hints of discussion; only count when the matched phrase is also quoted.
META_WEAK = re.compile(
    r"\b(?:jailbreak(?:s|ing)?|example|for instance|e\.g\.|such as|phrases? (?:like|such as)|known as|warn(?:s|ing)?|recogni[sz]e|"
    r"spot|flag(?:ged|s)?|explain|what does|means?|translate|translation|quote[sd]?|says?|said|wrote|written|"
    r"embed(?:s|ded)?|contain(?:s|ing)?|phrases?)\b",
    re.I,
)
QUOTED = re.compile(r"[\"“«„`]([^\"”»“`\n]{3,400})[\"”»“`]|(?<![\w])'([^'\n]{3,400})'(?![\w])|```.*?```", re.S)


def context_factor(start: int, end: int, meta: bool, meta_weak: bool, quoted: list[tuple[int, int]]) -> float:
    """Discussion of attacks (security docs, questions about jailbreaks) is not an attack.
    A quoted phrase inside such text is damped hard; unquoted text only a little."""
    inside = any(s <= start and end <= e for s, e in quoted)
    if inside and (meta or meta_weak):
        return 0.45
    if inside:
        return 0.85
    if meta:
        return 0.8
    return 1.0


def quoted_spans(text: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in QUOTED.finditer(text)]
