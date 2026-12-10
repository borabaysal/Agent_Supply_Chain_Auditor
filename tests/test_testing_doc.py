"""TESTING.md and the GitHub issue forms: links resolve, forms are valid, privacy warnings stay in place."""
import re
from pathlib import Path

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
    assert f"V={asca.__version__}\n" in text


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
