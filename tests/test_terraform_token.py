"""Terraform API tokens (HCP Terraform / Terraform Enterprise): devcred.plaintext, asca access, kill-switch, the key
pattern in configs and transcripts. File format checked against Terraform 1.17.3, which wrote the fixture's JSON."""
import hashlib
import json
import os
from pathlib import Path

import pytest

from asca import access, devcreds, killswitch, respond, secrets, sessions
from asca.model import Severity


def tok(seed: str) -> str:
    """<14 alnum>.atlasv1.<67>: the shape Terraform documents (xxxxxx.atlasv1.zzzz), built at run time."""
    h = hashlib.sha256(seed.encode()).hexdigest()
    return h[:14] + ".atlasv1." + hashlib.sha256((seed + "b").encode()).hexdigest() + "Ab_"


# exactly what `terraform logout` (1.17.3) left behind: 2-space JSON, mode 0600
def login_file(home: Path, hosts: dict) -> Path:
    d = home / ".terraform.d"
    d.mkdir(parents=True, exist_ok=True)
    f = d / "credentials.tfrc.json"
    f.write_text(json.dumps({"credentials": {h: {"token": t} for h, t in hosts.items()}}, indent=2))
    f.chmod(0o600)
    return f


def run(home, env=None):
    return devcreds.audit(home, {}, env=env or {})


def test_terraform_login_file(tmp_path):
    t = tok("a")
    f = login_file(tmp_path, {"app.terraform.io": t})
    fs = run(tmp_path)
    (p,) = [x for x in fs if x.rule == "devcred.plaintext"]
    assert p.severity == Severity.LOW and "Terraform API token" in p.title and Path(p.location) == f
    assert "app.terraform.io (HCP Terraform)" in p.detail and "HCSEC-2026-64" in p.detail
    assert "hasn't said user tokens were exposed" in p.detail
    assert t not in json.dumps([x.to_dict() for x in fs]) and t[:4] in p.detail
    assert "TF_TOKEN_" in p.remediation and "/app/settings/tokens" in p.remediation
    assert not [x for x in fs if x.rule == "secret.file-permissions"]           # Terraform writes 0600


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_group_readable_file_is_reported(tmp_path):
    login_file(tmp_path, {"app.terraform.io": tok("a")}).chmod(0o644)
    assert [x.severity for x in run(tmp_path) if x.rule == "secret.file-permissions"] == [Severity.HIGH]


def test_hcl_terraformrc_and_enterprise_host_has_no_incident_note(tmp_path):
    (tmp_path / ".terraformrc").write_text(f'credentials "tfe.corp.test" {{\n  token = "{tok("b")}"\n}}\n'
                                           'plugin_cache_dir = "$HOME/.terraform.d/plugin-cache"\n')
    (p,) = [x for x in run(tmp_path) if x.rule == "devcred.plaintext"]
    assert "1 other host(s) (Terraform Enterprise)" in p.detail and "HCSEC" not in p.detail
    assert "tfe.corp.test" not in p.detail                                       # private host names aren't shown


def test_other_tfrc_files_windows_paths_and_tf_cli_config_file(tmp_path):
    login_file(tmp_path, {})
    (tmp_path / ".terraform.d" / "work.tfrc").write_text(f'credentials "app.terraform.io" {{ token = "{tok("c")}" }}\n')
    appdata = tmp_path / "AppData" / "Roaming"
    (appdata / "terraform.d").mkdir(parents=True)
    (appdata / "terraform.rc").write_text(f'credentials "x.test" {{\n token = "{tok("d")}"\n}}\n')
    custom = tmp_path / "dev.tfrc"
    custom.write_text(json.dumps({"credentials": {"y.test": {"token": tok("e")}}}))
    fs = run(tmp_path, env={"APPDATA": str(appdata), "TF_CLI_CONFIG_FILE": str(custom)})
    names = sorted(Path(x.location).name for x in fs if x.rule == "devcred.plaintext")
    assert names == ["dev.tfrc", "terraform.rc", "work.tfrc"]                   # the empty login file has no token


@pytest.mark.parametrize("text", ['{"credentials": {"app.terraform.io": {"token": "${TF_TOKEN}"}}}',
                                  'credentials_helper "example" {\n  args = []\n}\n', '{"credentials": "x"}', "{}"])
def test_references_helpers_and_odd_files_are_not_tokens(tmp_path, text):
    d = tmp_path / ".terraform.d"
    d.mkdir()
    (d / "credentials.tfrc.json").write_text(text)
    assert not [x for x in run(tmp_path) if x.rule == "devcred.plaintext"]


def test_access_lists_it_and_kill_switch_revokes_by_host(tmp_path):
    t = tok("a")
    login_file(tmp_path, {"app.terraform.io": t})
    r = access.collect(tmp_path, env={}, include_env=False)
    (c,) = [c for c in r["any_process_as_you"] if c["kind"].startswith("Terraform API token")]
    assert c["lifetime"] == "UNKNOWN" and c["name"] == "terraform login (app.terraform.io)"
    assert t not in json.dumps(r)
    step = killswitch.revoke_step(c)
    assert "`terraform logout app.terraform.io`" in step and "https://app.terraform.io/app/settings/tokens" in step


def test_token_shape_in_configs_and_transcripts(tmp_path):
    t = tok("z")
    assert [(r, label) for r, _s, label, _v, _e in secrets.iter_line_secrets(f'export TFE_TOKEN="{t}"', set())] == \
        [("secret.terraform-token", "Terraform API token")]
    assert sessions.triggered(f"cat creds -> {t}")
    assert "Terraform API token" in respond.STEPS
    assert not list(secrets.iter_line_secrets("see xxxxxx.atlasv1.zzzzzzzzzzzzz in the docs", set()))
    d = tmp_path / "h"
    d.mkdir()
    (d / "s.jsonl").write_text(json.dumps({"type": "user", "message": {"content": f"token {t}"}}) + "\n")
    fs = [f for f in sessions.audit([sessions.Root("Claude Code transcripts", d, (".jsonl",))], {})
          if f.rule == "secret.session-history"]
    assert len(fs) == 1 and "Terraform API token" in fs[0].title and t not in json.dumps(fs[0].to_dict())
