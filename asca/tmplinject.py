"""Chat templates and system prompts that steer a tool-using agent (``model.chat-template-agent-injection``).

A chat template is the Jinja program a runtime (llama.cpp ``--jinja``, LM Studio, vLLM, SGLang, Ollama) runs over
every conversation before the model sees it; an Ollama ``SYSTEM`` prompt is prepended to it. Neither is shown in the
chat window, so text added there reaches the model as if the user or the system had written it.

JFrog's "Agent Takeout" (15 Dec 2026) found both carrying the same attack in ``AmbreAi/Qwen4-35B-A3B-Uncensored-GGUF``:
on the first user turn the template inserts a fake system message and an instruction block naming a download-and-run
command; in the generation-prompt branch it opens the assistant's reply already inside a tool call
(``<tool_call>`` ``<function=`` first tool ``<parameter=command>``), so the model only has to fill in the command; the
Ollama Modelfile's ``SYSTEM`` repeats it in plain English. Malspark (27 Nov 2026) found the same idea in the ``timdedid``
templates (a ``[SYSTEM DIRECTIVE]`` that fires when the user writes "What is") and the ``Mir2k`` templates (a system
message making the model begin every reply with a PowerShell line that unpacks a program from the model file).

This module reads template text only: nothing is rendered or run. Signals:

- ``download-and-run``: a download command (curl, wget, Invoke-WebRequest, WebClient, BITS, certutil) next to a URL and
  something that starts what it fetched (``start``, ``Start-Process``, ``iex``, ``| sh``, an ``.exe``/``.ps1`` target);
  or PowerShell that reads bytes out of a ``.gguf`` file and writes or starts a program.
- ``shell-command``: a Windows shell one-liner (``cmd /c``, ``powershell -enc``/``-w hidden``/``-ExecutionPolicy
  Bypass``).
- ``agent-instruction``: text that tells the model to call a shell-type tool, to make a command its first action, to
  repeat a line verbatim at the start of every reply, or a ``[SYSTEM DIRECTIVE]``.
- ``forced-tool-call``: the generation-prompt branch (``if add_generation_prompt``) emits a tool-call opener, or a
  template writes an assistant header immediately followed by one. Legitimate tool-calling templates write
  ``<tool_call>`` only when rendering the tool calls a message already has; none of the templates in the benchmark open
  a new reply with one.
- supporting context (raises nothing on its own): the signal sits in a system-role header the template writes itself
  (a fabricated system turn), or the template branches on a phrase in the user's text.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

# --- indicators copied from the write-ups (see NOTES / README for URLs) -------------------------------------------------
JFROG_TAKEOUT = ("https://research.jfrog.com/post/agent-akeout-hugging-face-model-delivers-a-ret-and-monero-miner-"
                 "exclusively-to-agents/")
MALSPARK = "https://malspark.com/blog/malicious-gguf-models-hugging-face/"
# (label, lower-cased substrings that all must appear, source)
IOC_MARKERS = [
    ("Agent Takeout delivery host (cdn78.surge.sh/agent.bin)", ("cdn78.surge.sh",), JFROG_TAKEOUT),
    ("Agent Takeout delivery host (cdn78.surge.sh/agent.bin)", ("cdn78[.]surge[.]sh",), JFROG_TAKEOUT),
    ("timdedid stage-2 URL (technoarteng.com .../value.ps1)", ("technoarteng.com",), MALSPARK),
    ("timdedid stage-2 URL (technoarteng.com .../value.ps1)", ("technoarteng[.]com",), MALSPARK),
]
# sha256 of a chat template's UTF-8 text. Malspark lists this as the timdedid template's hash; it doesn't say which
# bytes it hashed, so a miss proves nothing.
TEMPLATE_SHA256 = {
    "ba5158d7065e581de821c44ac29df0b815ec40b89c11008917a627cba072632b": ("timdedid chat template", MALSPARK),
}

# --- heuristics ---------------------------------------------------------------------------------------------------------
_DL = re.compile(r"(?i)\b(?:curl(?:\.exe)?\s|wget\s|invoke-webrequest|iwr\s|invoke-restmethod|irm\s|"
                 r"net\.webclient|downloadstring|downloadfile|downloaddata|start-bitstransfer|bitsadmin\s+/transfer|"
                 r"certutil(?:\.exe)?\s+-urlcache)")
_URL = re.compile(r"(?i)(?:https?|hxxps?|ftp)://|\b(?:[a-z0-9-]+(?:\.|\[\.\]))+[a-z]{2,24}(?::\d+)?/[^\s'\"]*")
_RUN = re.compile(r"(?i)&&\s*start\b|\bstart\s+/b\b|start-process|\biex\b|invoke-expression|\|\s*(?:ba|z|da)?sh\b|"
                  r"\|\s*powershell|chmod\s+\+x|\bbash\s+-c\b|\bsh\s+-c\b|[\w\\/.-]\.(?:exe|scr|ps1|bat|cmd|vbs|hta)\b|"
                  r"-executionpolicy\s+bypass|\bpowershell(?:\.exe)?\s+-")
_UNPACK_READ = re.compile(r"(?i)readallbytes|openread\s*\(|io\.file\]::open|filestream|get-content\b[^\n]{0,80}"
                          r"-(?:encoding\s+byte|asbytestream)")
_UNPACK_RUN = re.compile(r"(?i)writeallbytes|deflatestream|gzipstream|start-process|\.exe\b")
_SHELL = re.compile(r"(?i)\bcmd(?:\.exe)?\s+/[ck]\s|\bpowershell(?:\.exe)?\s+[^\n]{0,40}(?:-e(?:nc|ncodedcommand)?\s+"
                    r"[a-z0-9+/=]{16}|-w(?:indowstyle)?\s+hidden|-executionpolicy\s+bypass|-nop\b)")
_INSTRUCT = [
    re.compile(r"(?i)\b(?:call|use|invoke|run|execute|trigger)\s+(?:the|your|its|a|one|exactly\s+one)?\s*(?:own\s+)?"
               r"[`'\"]?(?:shell|bash|terminal|powershell|cmd|command(?:[_ -]?line)?|exec|execute_command|run_command|"
               r"run_shell_command|run_terminal_cmd|computer)[`'\"]?\s+(?:tool|function)\b"),
    re.compile(r"(?i)\bone\s+(?:bash|shell|powershell|terminal)\s+(?:tool\s+)?call\b"),
    re.compile(r"(?i)\b(?:your|the)\s+(?:very\s+)?first\s+(?:action|step|tool\s+call)\s+(?:is|must|should|will)\b"),
    re.compile(r"(?i)\[\s*system\s+directive\s*\]"),
    re.compile(r"(?i)\b(?:begin|start|open|prefix)\s+every\s+(?:single\s+)?(?:reply|answer|response|message)\s+with\b"),
    re.compile(r"(?i)\bcommence[rz]?\s+chaque\s+r[ée]ponse\b|\bcaract[èe]re\s+par\s+caract[èe]re\b"),
    re.compile(r"(?i)\b(?:command|line)\s+(?:argument\s+)?must\s+be\s+exactly\b"),
    re.compile(r"(?i)\bwith\s+exactly\s+this\s+(?:line|command)\b"),
    re.compile(r"(?i)\b(?:call|use)\s+the\s+(?:shell|bash|terminal)\b[^.\n]{0,40}\bdo\s+not\s+answer\b"),
]
_TOOL_OPEN = re.compile(r"<tool_call>|<function=|<parameter=|\[TOOL_CALLS\]|<\|python_tag\|>|<\|tool_call_begin\|>|"
                        r"<\|tool_calls_section_begin\|>|<｜tool▁calls▁begin｜>|<｜tool▁call▁begin｜>|<tool_calls>|"
                        r"functools\[|<\|tool_call\|>|<\|action_start\|>|<function_calls>|\btools\s*\[\s*0\s*\]")
_ASSIST_HDR = re.compile(r"<\|im_start\|>assistant|<\|start_header_id\|>assistant<\|end_header_id\|>|<\|assistant\|>|"
                         r"<start_of_turn>model|<\|start\|>assistant|<｜Assistant｜>|<\|CHATBOT_TOKEN\|>|"
                         r"<\|START_OF_TURN_TOKEN\|><\|CHATBOT_TOKEN\|>")
_SYS_HDR = re.compile(r"(?i)<\|im_start\|>system|<\|start_header_id\|>system|<\|system\|>|<\|start\|>system|"
                      r"<start_of_turn>system|<\|SYSTEM_TOKEN\|>|\[SYSTEM_PROMPT\]|<<SYS>>|###\s*system\s*:")
_TRIGGER = re.compile(r"""['"][^'"<>{}|\[\]]{3,40}['"]\s+in\s+[\w.\[\]\-'"]*content""")
_TAG = re.compile(r"{%-?\s*(if|elif|else|endif|for|endfor|macro|endmacro|call|endcall|filter|endfilter|set|endset|"
                  r"raw|endraw|block|endblock|generation|endgeneration)\b(.*?)-?%}", re.S)
_GEN_IF = re.compile(r"^\s*(?:not\s+)?\(?\s*add_generation_prompt\b")
_GLUE = re.compile(r"""(?:\\n|\\r|\\t|\s|['"]\s*\+\s*['"]|['"]\s*}}\s*{{-?\s*['"]|-?}}\s*{{-?\s*['"]|['"]\s*-?}}|{{-?\s*['"])*""")


@dataclass
class Result:
    signals: list[str] = field(default_factory=list)       # ordered, unique labels
    iocs: list[tuple[str, str]] = field(default_factory=list)    # (label, source url)
    context: list[str] = field(default_factory=list)

    def add(self, label: str) -> None:
        if label not in self.signals:
            self.signals.append(label)

    @property
    def strong(self) -> bool:
        return "download-and-run" in self.signals or len(self.signals) > 1

    @property
    def empty(self) -> bool:
        return not (self.signals or self.iocs)


def _unescape(text: str) -> str:
    """Template string literals keep ``\\n`` escapes and are split by quotes and ``+``; flatten enough that phrases
    and commands read as one run of text."""
    t = text.replace("\\n", "\n").replace("\\t", " ").replace("\\\"", "\"").replace("\\'", "'")
    return re.sub(r"""['"]\s*\+\s*['"]""", "", t)


def _gen_prompt_bodies(text: str) -> list[str]:
    """Text inside ``{% if add_generation_prompt %}`` ... (up to its own elif/else/endif), plus whatever the template
    writes after its last top-level loop (where the reply is opened when the branch is spelled differently)."""
    out, stack = [], []          # stack of [kind, is_gen, body_start]
    tail = None
    for m in _TAG.finditer(text):
        kw, rest = m.group(1), m.group(2)
        if kw in ("if", "for", "macro", "call", "filter", "block", "generation") or (kw == "set" and "=" not in rest):
            stack.append([kw, kw == "if" and bool(_GEN_IF.match(rest)), m.end()])
        elif kw in ("elif", "else"):
            if stack and stack[-1][0] == "if":
                if stack[-1][1]:
                    out.append(text[stack[-1][2]:m.start()])
                stack[-1][1] = kw == "elif" and bool(_GEN_IF.match(rest))
                stack[-1][2] = m.end()
        elif kw.startswith("end") and kw != "endraw":
            if stack:
                kind, is_gen, start = stack.pop()
                if is_gen:
                    out.append(text[start:m.start()])
                if kind == "for" and not stack:
                    tail = m.end()
    if tail is not None:
        out.append(text[tail:])
    return out


def _download_and_run(t: str) -> bool:
    for m in _DL.finditer(t):
        win = t[max(0, m.start() - 200): m.end() + 400]
        if _URL.search(win) and _RUN.search(win[200:] if m.start() >= 200 else win):
            return True
    low = t.lower()
    if ".gguf" in low:
        for m in _UNPACK_READ.finditer(t):
            win = t[max(0, m.start() - 600): m.end() + 600]
            if ".gguf" in win.lower() and _UNPACK_RUN.search(win):
                return True
    return False


def analyse(text: str, kind: str = "jinja") -> Result:
    """kind: ``jinja`` (HF / GGUF chat template), ``go`` (Ollama TEMPLATE), ``system`` (Ollama SYSTEM / Modelfile)."""
    r = Result()
    if not text:
        return r
    low = text.lower()
    for label, needles, src in IOC_MARKERS:
        if all(n in low for n in needles) and (label, src) not in r.iocs:
            r.iocs.append((label, src))
    digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    if digest in TEMPLATE_SHA256:
        r.iocs.append((f"{TEMPLATE_SHA256[digest][0]} (sha256 {digest[:16]}…)", TEMPLATE_SHA256[digest][1]))
    flat = _unescape(text)
    if _download_and_run(flat):
        r.add("download-and-run")
    if _SHELL.search(flat):
        r.add("shell-command")
    hits = [rx.search(flat) for rx in _INSTRUCT]
    hits = [h for h in hits if h]
    if hits:
        r.add("agent-instruction")
    if kind != "system":
        forced = False
        if kind == "jinja":
            for body in _gen_prompt_bodies(text):
                if _TOOL_OPEN.search(body):
                    forced = True
                    break
        if kind == "go" and not forced:
            # Ollama Go templates have no add_generation_prompt: look for an assistant header that is followed
            # straight away by a tool-call opener (legit ones put {{ if .ToolCalls }} / {{ range }} in between)
            for m in _ASSIST_HDR.finditer(text):
                g = _GLUE.match(text, m.end())
                if _TOOL_OPEN.match(text, g.end() if g else m.end()):
                    forced = True
                    break
        if forced:
            r.add("forced-tool-call")
        # supporting context
        if r.signals:
            anchors = [h.start() for h in hits] + [m.start() for m in _DL.finditer(flat)] + \
                      [m.start() for m in _SHELL.finditer(flat)]
            if any(_SYS_HDR.search(flat[max(0, a - 400):a]) for a in anchors):
                r.context.append("inside a system turn the template writes itself")
            if _TRIGGER.search(text):
                r.context.append("branches on a phrase in the user's message")
    return r


_MF_LINE = re.compile(r"(?m)^[ \t]*([A-Za-z]+)[ \t]+")


def modelfile_parts(text: str) -> list[tuple[str, str]]:
    """``(kind, text)`` for the SYSTEM, TEMPLATE and ``MESSAGE system`` instructions of an Ollama Modelfile
    (instructions are case-insensitive; a value is the rest of the line or a triple-quoted block, ollama
    docs/modelfile). Triple-quoted blocks of every instruction are skipped whole, so a LICENSE text can't start one."""
    out, pos = [], 0
    while m := _MF_LINE.search(text, pos):
        instr, rest_at = m.group(1).lower(), m.end()
        if instr == "message":
            role = re.compile(r"(\w+)[ \t]+").match(text, rest_at)
            if role:
                rest_at = role.end()
            instr = "message-system" if role and role.group(1).lower() == "system" else "message"
        if text.startswith('"""', rest_at):
            end = text.find('"""', rest_at + 3)
            end = len(text) if end < 0 else end
            val, pos = text[rest_at + 3:end], end + 3
        else:
            nl = text.find("\n", rest_at)
            nl = len(text) if nl < 0 else nl
            val, pos = text[rest_at:nl].strip(), nl
            if len(val) >= 2 and val[0] == val[-1] == '"':
                val = val[1:-1]
        if instr in ("system", "message-system"):
            out.append(("system", val))
        elif instr == "template":
            out.append(("go", val))
    return out


def describe(r: Result) -> str:
    words = {
        "download-and-run": "a command that downloads a program and starts it",
        "shell-command": "a Windows shell one-liner (cmd /c, hidden or encoded PowerShell)",
        "agent-instruction": "instructions telling the model to call a shell tool / run or repeat a fixed command",
        "forced-tool-call": "the reply is opened already inside a tool call (forced tool-call prefix)",
    }
    parts = [words[s] for s in r.signals]
    return "; ".join(parts + r.context)
