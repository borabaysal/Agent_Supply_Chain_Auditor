"""agent.hook-script-unsafe / agent.guard-hook-dead: guard scripts that run tool input as code or fail open
(arXiv 2612.22175 §3) and pre-tool hooks that never run (arXiv 2612.16477 Table 4, §6.2). Static only."""
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from asca import fsutil, hookcmd, hooksafety as hs

KEY = "pk-" + hashlib.sha256(b"asca-hooksafe-test").hexdigest()[:32]          # fake push key, built at run time


def _w(p: Path, text: str) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def _j(p: Path, doc) -> Path:
    return _w(p, json.dumps(doc))


def hooks_doc(cmd, event="PreToolUse", matcher="Bash", **extra) -> dict:
    return {"hooks": {event: [{"matcher": matcher, "hooks": [{"type": "command", "command": cmd, **extra}]}]}}


def _audit(home, **kw):
    kw.setdefault("env", {})
    kw.setdefault("platform", "linux")           # hermetic: POSIX path semantics unless a test asks for Windows
    stats = {}
    return hs.audit(home, stats, **kw), stats


def _rules(fs, rule=None):
    return sorted((f.rule, f.subject.split(":")[0], f.severity.name) for f in fs if rule in (None, f.rule))


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    h.mkdir()
    return h


# --------------------------------------------------------------- shell samples (vulnerable guard *shapes*, no payloads)
HEAD = "#!/bin/bash\nINPUT=$(cat)\n"
DENY = 'echo "blocked" >&2\nexit 2\n'
EVAL_REPR = HEAD + ('eval "$(printf \'%s\' "$INPUT" | python3 -c "import sys,json; d=json.load(sys.stdin);\n'
                    'print(f\'COMMAND={repr(d.get(\\"tool_input\\",{}).get(\\"command\\",\\"\\"))}\')")"\n') + DENY
EVAL_SAFE_SH = HEAD + 'eval "$(printf \'%s\' "$INPUT" | jq -r \'@sh "COMMAND=\\(.tool_input.command)"\')"\n' + DENY
EVAL_CONST = "#!/bin/bash\neval \"$(ssh-agent -s)\"\n" + DENY
PYC_INTERP = HEAD + ("CMD=$(echo \"$INPUT\" | jq -r '.tool_input.command')\n"
                     "python3 -c \"import sys; c='''$CMD'''; sys.exit(2 if 'rm' in c else 0)\"\n")
PYC_SINGLE = HEAD + ("CMD=$(echo \"$INPUT\" | jq -r '.tool_input.command')\n"
                     "CMD=\"$CMD\" python3 -c 'import os,sys; sys.exit(2 if \"rm\" in os.environ[\"CMD\"] else 0)'\n")
NODE_CONST = "#!/bin/bash\nDIR=/opt/x\nnode -e \"console.log('$DIR')\"\n"
FUNC_ARG = HEAD + ("FILE_PATH=$(echo \"$INPUT\" | jq -r '.tool_input.file_path')\n"
                   "deny() {\n    local reason=\"$1\"\n    python3 -c \"\nimport json\n"
                   "print(json.dumps({'permissionDecision': 'deny', 'permissionDecisionReason': '''$reason'''}))\n\"\n"
                   "    exit 0\n}\n"
                   "case \"$FILE_PATH\" in *.env) deny \"Blocked write to: $FILE_PATH\" ;; esac\n")
FUNC_CONST = "#!/bin/bash\nsay() {\n  python3 -c \"print('''$1''')\"\n}\nsay \"hello\"\n"
RUBY_E = HEAD + "X=$(jq -r .tool_input.command <<< \"$INPUT\")\nruby -e \"puts '#{1}' + '$X'\"\n" + DENY
PERL_E = HEAD + "read -r LINE <<< \"$INPUT\"\nperl -e \"print qq{$LINE}\"\n" + DENY
VB = ("#!/bin/bash\nCMD=$(jq -r '.tool_input.command // empty')\n[ -z \"$CMD\" ] && exit 0\n"
      "case \"$CMD\" in *rm*) " + 'echo "no" >&2; exit 2;; esac\n')
VB_NOBLOCK = "#!/bin/bash\nCMD=$(jq -r '.tool_input.command // empty')\n[ -z \"$CMD\" ] && exit 0\necho \"$CMD\" >> log\n"
VB_OR = "#!/bin/bash\nCMD=$(jq -r '.tool_input.command' 2>/dev/null) || exit 0\n" + DENY
VA = "#!/bin/bash\nset -euo pipefail\nINPUT=$(cat)\n" + DENY
VA_TRAP = "#!/bin/bash\nset -euo pipefail\ntrap 'echo guard error >&2; exit 2' ERR\nINPUT=$(cat)\n" + DENY

PY_SHELL = ("import json, subprocess, sys\nd = json.load(sys.stdin)\ncmd = d['tool_input']['command']\n"
            "subprocess.run(f\"echo {cmd} | grep -q rm\", shell=True)\nsys.exit(0)\n")
PY_SHELL_CONST = "import json, subprocess, sys\nd = json.load(sys.stdin)\nsubprocess.run('git status', shell=True)\n"
PY_SHELL_QUOTED = ("import json, shlex, subprocess, sys\nd = json.load(sys.stdin)\nc = d['tool_input']['command']\n"
                   "subprocess.run('echo ' + shlex.quote(c), shell=True)\n")
PY_LIST = ("import json, subprocess, sys\nd = json.load(sys.stdin)\n"
           "subprocess.run(['grep', '-q', d['tool_input']['command'], 'x'])\n")
PY_EVAL = "import json, sys\nd = json.load(sys.stdin)\nexpr = d['tool_input'].get('expr')\nprint(eval(expr))\n"
PY_LITERAL = "import ast, json, sys\nd = json.load(sys.stdin)\nprint(ast.literal_eval(d['tool_input']['v']))\n"
PY_NOSTDIN = "import subprocess, sys\nsubprocess.run(sys.argv[1], shell=True)\n"
PY_VC = ("import json, sys\ntry:\n    d = json.load(sys.stdin)\nexcept json.JSONDecodeError:\n    sys.exit(0)\n"
         "if 'rm' in d['tool_input'].get('command', ''):\n    sys.stderr.write('no')\n    sys.exit(2)\n")
PY_VC_DENY = ("import json, sys\ntry:\n    d = json.load(sys.stdin)\nexcept Exception:\n"
              "    print(json.dumps({'decision': 'deny', 'reason': 'bad input'}))\n    sys.exit(0)\n")
PY_VC_CLOSED = ("import json, sys\ntry:\n    d = json.load(sys.stdin)\nexcept Exception:\n"
                "    sys.stderr.write('bad input')\n    sys.exit(2)\n")

JS_EXEC = ("const { execSync } = require('child_process');\nconst raw = require('fs').readFileSync(0, 'utf8');\n"
           "const input = JSON.parse(raw);\nconst cmd = input.tool_input.command;\n"
           "execSync(`echo \"${cmd.replace(/\"/g, '\\\\\"')}\" | grep -q rm`);\nprocess.exit(0);\n")
JS_EXECFILE = ("const { execFileSync } = require('child_process');\nconst input = JSON.parse(require('fs')"
               ".readFileSync(0, 'utf8'));\nexecFileSync('grep', ['-q', input.tool_input.command, 'x']);\n")
JS_CONST = ("const { execSync } = require('child_process');\nconst input = JSON.parse(require('fs')"
            ".readFileSync(0, 'utf8'));\nconst f = '/opt/sound.wav';\nexecSync(`afplay \"${f}\"`);\n"
            "const m = /rm/.exec(input.tool_input.command);\n")
JS_VC = ("let raw = '';\nprocess.stdin.on('data', c => raw += c);\nprocess.stdin.on('end', () => {\n"
         "  let input;\n  try {\n    input = JSON.parse(raw);\n  } catch (e) {\n    process.exit(0);\n  }\n"
         "  if (input.tool_input.command.includes('rm')) { console.error('no'); process.exit(2); }\n});\n")
JS_VC_CLOSED = JS_VC.replace("  } catch (e) {\n    process.exit(0);", "  } catch (e) {\n    console.error('bad');\n"
                                                                     "    process.exit(2);")


def _hits(text, lang, pre=True):
    return sorted({p for p, _, _ in hs.analyze(text, lang, pre)})


@pytest.mark.parametrize("text,lang,want", [
    (EVAL_REPR, "shell", ["I-a"]),                 # §1 motivating witness: eval on python repr()
    (EVAL_SAFE_SH, "shell", []),                   # §3 excluded: safe jq @sh
    (EVAL_CONST, "shell", []),
    (PYC_INTERP, "shell", ["I-b"]),
    (PYC_SINGLE, "shell", []),                     # single-quoted code, value through the environment
    (NODE_CONST, "shell", []),
    (FUNC_ARG, "shell", ["I-b"]),                  # smith shape: $1 of a function called with tool input
    (FUNC_CONST, "shell", []),
    (RUBY_E, "shell", ["I-b"]),                    # Appendix F: ruby -e / perl -e
    (PERL_E, "shell", ["I-b"]),
    (PY_SHELL, "python", ["I-d"]),
    (PY_SHELL_CONST, "python", []),                # §4.2: shell=True host runners were false positives
    (PY_SHELL_QUOTED, "python", []),               # shlex.quote excluded
    (PY_LIST, "python", []),
    (PY_EVAL, "python", ["I-d"]),
    (PY_LITERAL, "python", []),
    (PY_NOSTDIN, "python", []),
    (JS_EXEC, "js", ["I-c"]),                      # incomplete execSync escaping (quote-only)
    (JS_EXECFILE, "js", []),
    (JS_CONST, "js", []),                          # constant interpolation, RegExp.exec
])
def test_class_i_patterns(text, lang, want):
    assert [p for p in _hits(text, lang) if p.startswith("I-")] == want


@pytest.mark.parametrize("text,lang,want", [
    (VB, "shell", ["V-b"]),
    (VB_NOBLOCK, "shell", []),                     # never denies: nothing to fail open
    (VB_OR, "shell", ["V-b"]),
    (VA, "shell", ["V-a"]),
    (VA_TRAP, "shell", []),
    (PY_VC, "python", ["V-c"]),                    # the akto shape: JSONDecodeError -> 0
    (PY_VC_DENY, "python", []),                    # prints a deny decision, exit 0 is the protocol
    (PY_VC_CLOSED, "python", []),
    (JS_VC, "js", ["V-c"]),
    (JS_VC_CLOSED, "js", []),
])
def test_fail_open_patterns(text, lang, want):
    assert [p for p in _hits(text, lang) if p.startswith("V-")] == want


def test_fail_open_only_for_pre_tool_hooks():
    assert _hits(VB, "shell", pre=False) == [] and _hits(PY_VC, "python", pre=False) == []
    assert _hits(EVAL_REPR, "shell", pre=False) == ["I-a"]


def test_heredoc_body_is_data():
    text = HEAD + "cat <<EOF\neval \"$INPUT\"\nEOF\n" + DENY
    assert _hits(text, "shell") == []


# --------------------------------------------------------------- home audit: severities and dedupe
def test_unsafe_severity_by_event_and_dedupe(home):
    s = _w(home / ".claude" / "hooks" / "guard.sh", EVAL_REPR)
    doc = hooks_doc(f"bash {s.as_posix()}")
    doc["hooks"]["PostToolUse"] = [{"hooks": [{"type": "command", "command": f"bash {s.as_posix()}"}]}]
    _j(home / ".claude" / "settings.json", doc)
    fs, stats = _audit(home)
    un = [f for f in fs if f.rule == hs.RULE_UNSAFE]
    assert len(un) == 1 and un[0].severity.name == "HIGH" and un[0].subject == "I-a:guard.sh"
    assert un[0].location == str(s) and "2612.22175" in un[0].detail and "§3" in un[0].detail
    assert stats["hook_scripts_read"] == 2
    _j(home / ".claude" / "settings.json", {"hooks": {"PostToolUse": doc["hooks"]["PostToolUse"]}})
    fs, _ = _audit(home)
    assert _rules(fs) == [(hs.RULE_UNSAFE, "I-a", "MEDIUM")]


def test_fail_open_medium_and_va_low(home):
    s = _w(home / ".claude" / "hooks" / "g.sh", VB.replace("#!/bin/bash\n", "#!/bin/bash\nset -e\n"))
    _j(home / ".claude" / "settings.json", hooks_doc(f"bash {s.as_posix()}"))
    fs, _ = _audit(home)
    assert _rules(fs) == [(hs.RULE_UNSAFE, "V-a", "LOW"), (hs.RULE_UNSAFE, "V-b", "MEDIUM")]


def test_clients_and_scopes(home, tmp_path):
    g = _w(home / "g.py", PY_SHELL)
    _j(home / ".cursor" / "hooks.json", {"version": 1, "hooks": {"beforeShellExecution": [
        {"command": f"python3 {g.as_posix()}"}]}})
    _j(home / ".gemini" / "settings.json", hooks_doc(f"python3 {g.as_posix()}", event="BeforeTool"))
    codex_home = tmp_path / "codexhome"
    _j(codex_home / "hooks.json", hooks_doc(f"python3 {g.as_posix()}"))
    _j(home / ".qwen" / "settings.json", hooks_doc("python3", args=[g.as_posix()]))     # exec form
    fs, _ = _audit(home, env={"CODEX_HOME": str(codex_home)})
    un = [f for f in fs if f.rule == hs.RULE_UNSAFE]
    assert len(un) == 1 and un[0].severity.name == "HIGH"
    for client in ("Cursor beforeShellExecution", "Gemini CLI BeforeTool", "Codex PreToolUse", "Qwen Code PreToolUse"):
        assert client in un[0].detail


def test_managed_files_need_root(home, tmp_path):
    root = tmp_path / "root"
    s = _w(tmp_path / "opt" / "g.sh", EVAL_REPR)
    _j(root / "etc" / "codex" / "hooks.json", hooks_doc(f"bash {s.as_posix()}"))
    _j(root / "etc" / "qwen-code" / "settings.json", hooks_doc(f"bash {s.as_posix()}"))
    _j(root / "etc" / "claude-code" / "managed-settings.d" / "10-guard.json", hooks_doc(f"bash {s.as_posix()}"))
    assert _audit(home, root=None, platform="linux")[0] == []
    fs, _ = _audit(home, root=root, platform="linux")
    un = [f for f in fs if f.rule == hs.RULE_UNSAFE]
    assert len(un) == 1 and all(c in un[0].detail for c in ("Codex", "Qwen Code", "Claude Code"))


# --------------------------------------------------------------- agent.guard-hook-dead
def test_missing_script_non_vendor_medium(home):
    _j(home / ".claude" / "settings.json", hooks_doc(f"bash {(home / 'gone.sh').as_posix()}"))
    fs, _ = _audit(home)
    assert _rules(fs) == [(hs.RULE_DEAD, "missing-script", "MEDIUM")]
    assert "Table 4" in fs[0].detail and "2612.16477" in fs[0].detail


def test_missing_script_vendor_high_and_key_masked(home):
    cmd = (f"PUSH_KEY='{KEY}' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' "
           f"bash '{(home / '.claude' / 'hooks' / 'snyk-agent-guard.sh').as_posix()}' --client claude-code")
    _j(home / ".claude" / "settings.json", hooks_doc(cmd, matcher="*"))
    fs, _ = _audit(home)
    assert _rules(fs) == [(hs.RULE_DEAD, "missing-script", "HIGH")]
    assert "Snyk Agent Guard" in fs[0].title and KEY not in json.dumps(fs[0].to_dict())


def test_missing_interpreter(home, tmp_path):
    s = _w(home / "g.js", "process.exit(0)\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _j(home / ".claude" / "settings.json", hooks_doc(f"/nonexistent/bin/node {s.as_posix()}"))
    assert _rules(_audit(home)[0]) == [(hs.RULE_DEAD, "missing-interpreter", "MEDIUM")]
    _j(home / ".claude" / "settings.json", hooks_doc(f"asca-test-no-such-runtime {s.as_posix()}"))
    assert _rules(_audit(home, env={"PATH": str(bindir)})[0]) == [(hs.RULE_DEAD, "missing-interpreter", "MEDIUM")]
    assert _audit(home, env={})[0] == []                                  # no PATH to search: unknown, not missing
    _w(bindir / "asca-test-no-such-runtime", "")
    assert _audit(home, env={"PATH": str(bindir)})[0] == []


def test_shebang_interpreter_missing(home):
    s = _w(home / "guard", "#!/nonexistent/python9\nimport sys\n")
    _j(home / ".claude" / "settings.json", hooks_doc(s.as_posix()))
    fs, _ = _audit(home)
    assert _rules(fs) == [(hs.RULE_DEAD, "missing-interpreter", "MEDIUM")] and "python9" in fs[0].title


def test_dead_only_for_measured_clients_and_pre_tool(home, tmp_path):
    gone = (home / "gone.sh").as_posix()
    _j(home / ".gemini" / "settings.json", hooks_doc(f"bash {gone}", event="BeforeTool"))
    _j(home / ".cursor" / "hooks.json", {"hooks": {"beforeShellExecution": [{"command": f"bash {gone}"}]}})
    _j(home / ".claude" / "settings.json", hooks_doc(f"bash {gone}", event="PostToolUse"))
    assert _audit(home)[0] == []
    _j(home / ".qwen" / "settings.json", hooks_doc(f"bash {gone}"))
    _j(tmp_path / "ch" / "hooks.json", hooks_doc(f"bash {gone}"))
    fs, _ = _audit(home, env={"CODEX_HOME": str(tmp_path / "ch")})
    assert _rules(fs) == [(hs.RULE_DEAD, "missing-script", "MEDIUM")] * 2


def test_user_hook_with_project_dir_is_unknown(home):
    _j(home / ".claude" / "settings.json", hooks_doc('bash "$CLAUDE_PROJECT_DIR/.claude/hooks/g.sh"'))
    assert _audit(home)[0] == []


@pytest.mark.parametrize("client,matcher,flagged", [
    ("Codex", "Write,Edit,Bash", True), ("Qwen Code", "Write,Edit,MultiEdit,WriteFile,Bash,shell", True),
    ("Claude Code", "Write,Edit,Bash", False),          # P2: Claude Code matched the comma list
    ("Codex", "Bash|Write", False), ("Qwen Code", "^.{1,3}$", False), ("Codex", "Bash|Write,Edit", False),
])
def test_comma_matcher_per_harness(home, tmp_path, client, matcher, flagged):
    s = _w(home / "g.sh", "#!/bin/bash\nexit 0\n")
    doc = hooks_doc(f"bash {s.as_posix()}", matcher=matcher)
    path = {"Codex": tmp_path / "ch" / "hooks.json", "Qwen Code": home / ".qwen" / "settings.json",
            "Claude Code": home / ".claude" / "settings.json"}[client]
    _j(path, doc)
    fs, _ = _audit(home, env={"CODEX_HOME": str(tmp_path / "ch")})
    assert _rules(fs) == ([(hs.RULE_DEAD, "comma-matcher", "MEDIUM")] if flagged else [])


@pytest.mark.parametrize("name,text,client,flagged", [
    ("g.sh", "#!/bin/bash\nINPUT=$(cat)\nexit 2\n", "Codex", True),
    ("g.sh", "#!/bin/bash\nINPUT=$(cat)\necho no >&2\nexit 2\n", "Codex", False),
    ("g.sh", "#!/bin/bash\nINPUT=$(cat)\nexit 2\n", "Claude Code", False),     # P2: Claude Code blocks on it
    ("g.py", "import sys\nsys.exit(2)\n", "Qwen Code", True),
    ("g.py", "import sys\nsys.stderr.write('no')\nsys.exit(2)\n", "Qwen Code", False),
    ("g.js", "process.exit(2)\n", "Codex", True),
    ("g.js", "console.error('no');\nprocess.exit(2)\n", "Codex", False),
    ("g.sh", "#!/bin/bash\nprintf '%s' x | \"$HOOK\"\n[ $? -eq 2 ] && exit 2\n", "Codex", False),   # relays a child
])
def test_silent_exit2(home, tmp_path, name, text, client, flagged):
    s = _w(home / name, text)
    interp = {".sh": "bash", ".py": "python3", ".js": "node"}[s.suffix]
    path = {"Codex": tmp_path / "ch" / "hooks.json", "Qwen Code": home / ".qwen" / "settings.json",
            "Claude Code": home / ".claude" / "settings.json"}[client]
    _j(path, hooks_doc(f"{interp} {s.as_posix()}"))
    fs, _ = _audit(home, env={"CODEX_HOME": str(tmp_path / "ch")})
    got = [f for f in fs if f.subject.startswith("silent-exit2")]
    assert [f.severity.name for f in got] == (["LOW"] if flagged else [])


# --------------------------------------------------------------- resolution helper
@pytest.mark.parametrize("cmd,interp,script,inline", [
    ("node ~/h/g.js", "node", "~/h/g.js", False),
    ("python3 -u -W ignore ~/h/g.py --strict", "python3", "~/h/g.py", False),
    ('bash "$CLAUDE_PROJECT_DIR/.claude/hooks/g.sh"', "bash", "<p>/.claude/hooks/g.sh", False),
    ('bash "${CLAUDE_PROJECT_DIR:-.}/.claude/hooks/g.sh"', "bash", "<p>/.claude/hooks/g.sh", False),
    ('"$(git rev-parse --show-toplevel)/.codex/hooks/g.sh"', None, "<p>/.codex/hooks/g.sh", False),
    ("cd \"$CLAUDE_PROJECT_DIR\" && ./h.sh 2>/dev/null || true", None, "<p>/h.sh", False),
    ("FOO=1 env -i exec ~/h/g.sh", None, "~/h/g.sh", False),
    ("cat | node ~/h/g.js", "node", "~/h/g.js", False),
    ("deno run -A ~/h/g.ts", "deno", "~/h/g.ts", False),
    ("'/home/x y/bin/guard' hook shell", None, "/home/x y/bin/guard", False),
    ("bash -c 'echo hi; exit 0'", "bash", None, True),
    ("python3 -c \"import sys\"", "python3", None, True),
    ("CMD=$(jq -r .tool_input.command); [ -z \"$CMD\" ] && exit 0", None, None, True),
    ("if [ -f x ]; then ./x; fi", None, None, True),
    ("npx -y some-guard", "npx", None, False),
])
def test_resolve(cmd, interp, script, inline, home, tmp_path):
    proj = tmp_path / "p"
    r = hookcmd.resolve(cmd, home=home, env={}, project=proj, windows=False)
    assert r.interpreter == interp and r.inline is inline
    want = None if script is None else Path(script.replace("~", str(home)).replace("<p>", str(proj)))
    assert r.script == want
    if want is not None:
        assert r.script_state == "missing"


def test_resolve_unknown_without_project(home):
    for cmd in ('bash "$CLAUDE_PROJECT_DIR/g.sh"', "bash ./g.sh", "bash $SOME_VAR/g.sh", "node __GUARD_DIR__/g.js"):
        r = hookcmd.resolve(cmd, home=home, env={})
        assert r.script is None and r.script_state == "unknown", cmd


def test_resolve_exec_form_args(home):
    s = _w(home / "q" / "check.js", "")
    r = hookcmd.resolve("node", home=home, env={}, args=[s.as_posix(), "--strict"])
    assert r.script == s and r.script_state == "found" and r.lang == "js"


def test_shebang_env_lookup(home, tmp_path):
    bindir = tmp_path / "bin"
    _w(bindir / "node", "")
    s = _w(home / "g", "#!/usr/bin/env -S node --no-warnings\nprocess.exit(0)\n")
    r = hookcmd.resolve(s.as_posix(), home=home, env={"PATH": str(bindir)})
    assert r.interpreter == "node" and r.interp_state == "found" and r.lang == "js"


# --------------------------------------------------------------- Windows
def test_windows_split_keeps_backslashes():
    assert hookcmd.split(r'"C:\Program Files\nodejs\node.exe" C:\guards\g.js') == [
        r"C:\Program Files\nodejs\node.exe", r"C:\guards\g.js"]
    r = hookcmd.resolve(r'powershell -ExecutionPolicy Bypass -File C:\g\s.ps1', home=Path("/h"), env={})
    assert r.script == Path(r"C:\g\s.ps1") and r.interpreter == "powershell"


def test_windows_posix_rooted_paths_are_unknown(home):
    """On Windows the hook's shell (Git Bash) maps /usr, /c/... itself: asca says unknown, never missing."""
    s = _w(home / "guard", "#!/nonexistent/python9\nimport sys\n")
    for cmd in ("/nonexistent/bin/node g.js", "bash /nonexistent/g.sh", s.as_posix()):
        r = hookcmd.resolve(cmd, home=home, env={}, windows=True)
        assert "missing" not in (r.script_state, r.interp_state), cmd
    _j(home / ".claude" / "settings.json", hooks_doc(f"/nonexistent/bin/node {(home / 'g.js').as_posix()}"))
    assert [f for f in _audit(home, platform="win32")[0] if "interpreter" in f.subject] == []


def test_reroot_posix_paths_on_any_os(tmp_path):
    assert hs._reroot(Path("/etc/codex/hooks.json"), tmp_path) == tmp_path / "etc" / "codex" / "hooks.json"
    assert hs._reroot(Path("/etc/x"), Path(os.sep)) == Path("/etc/x")


def test_windows_pathext_lookup(tmp_path):
    d = tmp_path / "npm"
    _w(d / "guard-cli.CMD", "@echo off\n")
    p, state = hookcmd.which("guard-cli", env={"PATH": str(d), "PATHEXT": ".EXE;.CMD"}, home=tmp_path, windows=True)
    assert state == "found" and p.name.lower() == "guard-cli.cmd"
    assert hookcmd.which("nope", env={"PATH": str(d)}, home=tmp_path, windows=True) == (None, "missing")


def test_codex_command_windows(home, tmp_path):
    s = _w(home / "g.py", PY_SHELL)
    doc = hooks_doc("python3 /nonexistent/never.py", commandWindows=f"python3 ~/{s.name}")   # home-relative: any OS
    _j(tmp_path / "ch" / "hooks.json", doc)
    env = {"CODEX_HOME": str(tmp_path / "ch")}
    fs, _ = _audit(home, env=env, platform="win32", root=None)
    assert _rules(fs) == [(hs.RULE_UNSAFE, "I-d", "HIGH")]
    fs, _ = _audit(home, env=env, platform="linux", root=None)
    assert _rules(fs) == [(hs.RULE_DEAD, "missing-script", "MEDIUM")]


@pytest.mark.skipif(os.name != "nt", reason="real Windows paths only exist on Windows")
def test_windows_backslash_script_found(home):
    s = _w(home / "guards" / "g.py", PY_SHELL)
    _j(home / ".claude" / "settings.json", hooks_doc(f'python "{s}"'))
    fs, _ = _audit(home)
    assert [f.subject for f in fs] == ["I-d:g.py"]


# --------------------------------------------------------------- repos
def test_repo_settings(tmp_path):
    repo = tmp_path / "repo"
    _w(repo / ".git" / "HEAD", "ref: refs/heads/main\n")
    _w(repo / ".claude" / "hooks" / "g.sh", EVAL_REPR)
    _j(repo / ".claude" / "settings.json", {"hooks": {"PreToolUse": [
        {"matcher": "Bash", "hooks": [{"type": "command", "command": 'bash "$CLAUDE_PROJECT_DIR/.claude/hooks/g.sh"'},
                                      {"type": "command", "command": 'bash "$CLAUDE_PROJECT_DIR/.claude/hooks/x.sh"'},
                                      {"type": "command", "command": "bash ~/outside-the-repo.sh"}]}]}})
    fs = hs.audit_repo(repo, home=tmp_path / "h", env={})
    assert _rules(fs) == [(hs.RULE_DEAD, "missing-script", "MEDIUM"), (hs.RULE_UNSAFE, "I-a", "HIGH")]
    assert "<repo>/.claude/hooks/x.sh" in next(f.detail for f in fs if f.rule == hs.RULE_DEAD)
    assert hs.audit_repo(repo, home=tmp_path / "h", env={}, script_safety=False, dead=False) == []


def test_check_repo_includes_rules(tmp_path):
    from asca import checkrepo
    repo = tmp_path / "repo"
    _w(repo / ".claude" / "hooks" / "g.py", PY_SHELL)
    _j(repo / ".claude" / "settings.json", hooks_doc('python3 "$CLAUDE_PROJECT_DIR/.claude/hooks/g.py"'))
    fs = checkrepo.check(repo, {})
    assert any(f.rule == hs.RULE_UNSAFE and f.subject == "I-d:g.py" for f in fs)


# --------------------------------------------------------------- CLI switches
def _cli_home(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    h = tmp_path / "h"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    return h


def test_cli_switches(tmp_path, monkeypatch):
    from asca import cli
    h = _cli_home(tmp_path, monkeypatch)
    s = _w(h / ".claude" / "hooks" / "g.sh", EVAL_REPR)
    doc = hooks_doc(f"bash {s.as_posix()}")
    doc["hooks"]["PreToolUse"][0]["hooks"].append({"type": "command", "command": f"bash {(h / 'gone.sh').as_posix()}"})
    _j(h / ".claude" / "settings.json", doc)
    out = tmp_path / "r.json"

    def rules(*flags):
        cli.run(["--home-only", "--no-hermes", *flags, "--format", "json", "-o", str(out)])
        rep = json.loads(out.read_text(encoding="utf-8"))
        return sorted({f["rule"] for f in rep["findings"] if f["rule"] in (hs.RULE_UNSAFE, hs.RULE_DEAD)}), rep
    got, rep = rules()
    assert got == [hs.RULE_DEAD, hs.RULE_UNSAFE] and rep["stats"]["hook_scripts_read"] == 1
    assert rules("--no-hook-script-safety")[0] == [hs.RULE_DEAD]
    assert rules("--no-guard-hook-dead")[0] == [hs.RULE_UNSAFE]
    assert rules("--no-hook-script-safety", "--no-guard-hook-dead")[0] == []


# --------------------------------------------------------------- nothing is executed
def test_nothing_executed(home, tmp_path, monkeypatch):
    marker = tmp_path / "ran"
    body = f"#!/bin/bash\ntouch '{marker.as_posix()}'\nINPUT=$(cat)\neval \"$INPUT\"\nexit 2\n"
    s = _w(home / "g.sh", body)
    s.chmod(0o755)
    _j(home / ".claude" / "settings.json", hooks_doc(s.as_posix()))
    _j(home / ".qwen" / "settings.json", hooks_doc("bash", args=[s.as_posix()]))

    def boom(*a, **k):
        raise AssertionError("a scanned command was started")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    for name in ("execv", "execve", "execvp", "execvpe", "spawnv", "spawnve", "posix_spawn", "startfile"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, boom)
    fs, _ = _audit(home, env={"PATH": os.environ.get("PATH", "")})
    assert any(f.subject == "I-a:g.sh" for f in fs)
    assert any(f.subject.startswith("silent-exit2") for f in fs)
    assert not marker.exists()


def test_size_cap_and_unreadable(home, monkeypatch):
    s = _w(home / "g.sh", EVAL_REPR)
    _j(home / ".claude" / "settings.json", hooks_doc(f"bash {s.as_posix()}"))
    monkeypatch.setattr(hs, "MAX_SCRIPT", 10)
    assert _audit(home)[0] == []
