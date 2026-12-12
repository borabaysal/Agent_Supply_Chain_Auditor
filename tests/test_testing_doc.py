"""TESTING.md and the GitHub issue forms: links resolve, forms are valid, privacy warnings stay in place."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import asca
from asca import yamlmini

ROOT = Path(__file__).resolve().parent.parent
FORMS = ROOT / ".github" / "ISSUE_TEMPLATE"
REPO_URL = "https://github.com/borabaysal/Agent_Supply_Chain_Auditor"


def _anchors(md: str) -> set[str]:
    """GitHub's heading anchors: lowercase, drop punctuation except - and _, spaces to -."""
    out = set()
    for h in re.findall(r"(?m)^#{1,6} +(.+?) *$", md):
        out.add(re.sub(r"[^\w\- ]", "", h.lower().replace("`", "")).replace(" ", "-"))
    return out


def test_readme_points_to_testing_near_the_top():
    head = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()[:8]
    assert any("[TESTING.md](TESTING.md)" in line for line in head)


def test_testing_links_resolve():
    text = (ROOT / "TESTING.md").read_text(encoding="utf-8")
    own = _anchors(text)
    readme = _anchors((ROOT / "README.md").read_text(encoding="utf-8"))
    links = re.findall(r"\]\(([^)\s]+)\)", text)
    assert len(links) > 10
    for link in links:
        if link.startswith("http"):
            if link.startswith(REPO_URL + "/blob/main/"):
                path, _, frag = link[len(REPO_URL + "/blob/main/"):].partition("#")
                assert (ROOT / path).exists(), link
                if frag:
                    assert frag in _anchors((ROOT / path).read_text(encoding="utf-8")), link
            if "template=" in link:
                assert (FORMS / link.split("template=")[1]).is_file(), link
            continue
        path, _, frag = link.partition("#")
        if path:
            assert (ROOT / path).exists(), link
        if frag:
            assert frag in (readme if path == "README.md" else own), link


def test_testing_example_version_is_current():
    """The copy-paste version moves with each release (one of the files a release bump touches)."""
    text = (ROOT / "TESTING.md").read_text(encoding="utf-8")
    vs = re.findall(r"(?m)^V=(\S+)$", text)
    assert len(vs) >= 3 and set(vs) == {asca.__version__}, vs


def test_issue_forms_are_valid():
    seen = {}
    for f in sorted(FORMS.glob("*.yml")):
        d = yamlmini.load(f.read_text(encoding="utf-8"))
        assert isinstance(d, dict), f
        seen[f.name] = d
    assert seen["config.yml"]["blank_issues_enabled"] is True
    assert any("security/advisories/new" in c["url"] for c in seen["config.yml"]["contact_links"])
    for name, label in (("tester-feedback.yml", "tester-feedback"), ("code-review.yml", "code-review")):
        d = seen[name]
        assert d["name"] and d["description"] and d["labels"] == [label]
        ids = [b["id"] for b in d["body"] if b["type"] != "markdown"]
        assert len(ids) == len(set(ids)) and all(re.fullmatch(r"[a-z0-9-]+", i) for i in ids)
        for b in d["body"]:
            assert b["type"] in ("markdown", "input", "textarea", "dropdown", "checkboxes")
            if b["type"] != "markdown":
                assert b["attributes"]["label"]
            if b["type"] != "markdown":
                assert "`" not in b["attributes"]["label"], b["id"]           # labels don't render Markdown
            if b["type"] == "dropdown":
                assert b["attributes"]["options"]
                # a required dropdown shows its first option as if chosen; optional ones start at "None"
                assert not b.get("validations", {}).get("required"), b["id"]
            ph = b.get("attributes", {}).get("placeholder")
            assert ph is None or str(ph).startswith("e.g. "), b["id"]       # an example, not a preset answer


def test_tester_form_warns_before_anything_is_pasted():
    d = yamlmini.load((FORMS / "tester-feedback.yml").read_text(encoding="utf-8"))
    first = d["body"][0]
    assert first["type"] == "markdown"
    warn = first["attributes"]["value"]
    for word in ("public", "paths", "usernames", "report", "key"):
        assert word in warn.lower(), word


def test_code_review_form_sends_security_bugs_to_private_reporting():
    d = yamlmini.load((FORMS / "code-review.yml").read_text(encoding="utf-8"))
    assert "security/advisories/new" in d["body"][0]["attributes"]["value"]


def test_share_commands_cover_windows():
    """/tmp doesn't exist on Windows, and Windows PowerShell 5.1's `>` writes UTF-16: read the report file instead."""
    text = (ROOT / "TESTING.md").read_text(encoding="utf-8")
    share = text[text.index("## 4. Tell me what you found"):text.index("## Reviewing the code")]
    assert "```powershell" in share and "$env:TEMP" in share and "ConvertFrom-Json" in share
    assert " > " not in share                      # no stdout redirection to a file


# -- paste safety -------------------------------------------------------------------------------------------------
# A tester recording a demo on macOS pasted TESTING.md section 2 into zsh: a separate `V=` block was skipped (empty $V),
# an example-output line "# OK: …" ran as a command (interactive zsh has no comments: INTERACTIVE_COMMENTS is off), and
# "# or: uv tool install <that file>" was parsed as a redirection. Every block a reader pastes must survive that.

def _blocks(text: str, lang: str = "bash") -> list[str]:
    return re.findall(rf"(?ms)^```{lang}\n(.*?)^```", text)


def _paste_blocks() -> list[tuple[str, str]]:
    testing = (ROOT / "TESTING.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    install = readme[readme.index("### A. Install the `asca` command"):readme.index("### Try it first")]
    return [(f"TESTING.md bash block {i + 1}", b) for i, b in enumerate(_blocks(testing))] + \
        [(f"README install block {i + 1}", b) for i, b in enumerate(_blocks(install))]


def paste_problems(block: str, version: str) -> list[str]:
    out = []
    lines = [ln for ln in block.splitlines() if ln.strip()]
    for ln in lines:
        if re.search(r"(^|\s)#", ln):
            out.append(f"comment (zsh runs '#' as a command when pasted): {ln.strip()}")
        if re.search(r"<[A-Za-z][^>]*>|…|\[\.\.\.\]", ln):
            out.append(f"placeholder (a shell reads <x> as a redirection): {ln.strip()}")
    if re.search(r"\$\{?V\b", block):
        if not lines or not re.fullmatch(r"V=\S+", lines[0]):
            out.append("uses $V but doesn't set it on its first line")
        elif lines[0] != f"V={version}":
            out.append(f"{lines[0]} is not the current version {version}")
    return out


def test_paste_checker_catches_what_broke_in_zsh():
    old = ("uvx x verify pypi pypi:agent_supply_chain_auditor-$V-py3-none-any.whl\n"
           "# OK: agent_supply_chain_auditor-…-py3-none-any.whl\n"
           "pipx install f.whl     # or: uv tool install <that file>\n")
    found = paste_problems(old, "1.0.0")
    assert any("doesn't set it" in p for p in found)
    assert sum(p.startswith("comment") for p in found) == 2
    assert any(p.startswith("placeholder") for p in found)
    assert paste_problems("V=1.0.0\necho $V\n", "1.0.0") == []
    assert paste_problems("V=0.9.0\necho $V\n", "1.0.0")


def test_every_pasted_block_is_safe_in_zsh_and_bash():
    blocks = _paste_blocks()
    assert len(blocks) >= 8
    bad = {name: p for name, b in blocks if (p := paste_problems(b, asca.__version__))}
    assert not bad, bad


def test_section_2_is_optional_and_sets_its_version_in_each_block():
    text = (ROOT / "TESTING.md").read_text(encoding="utf-8")
    sec = text[text.index("## 2. Check the package"):text.index("## 3. Try it")]
    assert "**Optional.**" in sec[:300] and "(#3-try-it-without-trusting-it-then-for-real)" in sec[:300]
    blocks = _blocks(sec)
    assert len(blocks) == 3 and all(b.startswith(f"V={asca.__version__}\n") for b in blocks)
    for b in blocks[:2]:                     # nothing is installed if the check before it fails
        assert re.search(r"&&\n(uv tool|pipx) install", b), b


def test_readme_answers_the_homebrew_question():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "There's no Homebrew formula for asca itself: Homebrew installs uv, and uv installs asca." in readme


@pytest.mark.parametrize("shell", ["bash", "zsh"])
def test_blocks_parse_in_bash_and_zsh(shell, tmp_path):
    """Syntax check only (`-n` reads and parses, runs nothing). zsh is the macOS default; the CI macOS runner has it."""
    exe = shutil.which(shell)
    if not exe:
        pytest.skip(f"{shell} not installed")
    for name, b in _paste_blocks():
        f = tmp_path / "block.sh"
        f.write_text(b, encoding="utf-8")
        r = subprocess.run([exe, "-f", "-n", str(f)] if shell == "zsh" else [exe, "-n", str(f)],
                           capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, (name, r.stderr)
