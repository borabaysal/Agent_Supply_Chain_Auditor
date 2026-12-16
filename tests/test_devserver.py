"""CVE-2026-140097: Vite dev servers on the network on a vulnerable Vite (repo.vite-exposed-vulnerable), and the
kits' marks on the host (host.vite-kit)."""
import json

import pytest

from asca import checkrepo, devserver
from asca.model import Severity


def _proj(d, *, scripts=None, vite=None, plus=None, alias=False, config=None, lock=None):
    d.mkdir(parents=True, exist_ok=True)
    deps = {"vite": "^8.0.0"} if vite or not plus else {}
    if plus:
        deps["vite-plus"] = "^1.0.0"
    (d / "package.json").write_text(json.dumps({"name": "app", "scripts": scripts or {"dev": "vite"},
                                                "devDependencies": deps}), encoding="utf-8")
    if vite:
        p = d / "node_modules" / "vite"
        p.mkdir(parents=True)
        name = devserver.PLUS_CORE if alias else "vite"
        (p / "package.json").write_text(json.dumps({"name": name, "version": vite}), encoding="utf-8")
    if plus:
        p = d / "node_modules" / "vite-plus"
        p.mkdir(parents=True)
        (p / "package.json").write_text(json.dumps({"name": "vite-plus", "version": plus}), encoding="utf-8")
    if config:
        (d / "vite.config.ts").write_text(config, encoding="utf-8")
    if lock:
        name, text = lock
        (d / name).write_text(text, encoding="utf-8")
    return d


def _one(repo):
    fs = devserver.audit_repo(repo)
    assert len(fs) <= 1, fs
    return fs[0] if fs else None


# ------------------------------------------------------------------ versions
@pytest.mark.parametrize("ver,fix", [("8.3.6", "8.3.7"), ("8.3.7", None), ("8.2.4", "8.2.6"), ("8.2.6", None),
                                     ("8.1.6", "8.1.7"), ("8.0.0", "8.1.7"), ("7.3.7", "7.3.8"), ("7.3.8", None),
                                     ("6.4.5", "6.4.6"), ("6.4.6", None), ("5.4.10", "6.4.6"), ("4.0.0", "6.4.6"),
                                     ("3.2.0", None), ("8.4.4", None)])
def test_vite_ranges(ver, fix):
    assert devserver.vulnerable("vite", ver) == fix


def test_vite_plus_ranges():
    assert devserver.vulnerable("vite-plus", "1.5.0") == "1.5.1"
    assert devserver.vulnerable("vite-plus", "1.5.1") is None


# ------------------------------------------------------------------ grading
def test_exposed_and_vulnerable_is_critical(tmp_path):
    f = _one(_proj(tmp_path, scripts={"dev": "vite --host"}, vite="7.3.7"))
    assert f.severity == Severity.CRITICAL and f.rule == "repo.vite-exposed-vulnerable"
    assert "CVE-2026-140097" in f.title and "script `dev` runs `vite --host`" in f.detail
    assert "Upgrade vite to 7.3.8" in f.remediation and "Patching doesn't undo" in f.remediation


def test_vulnerable_not_exposed_is_medium(tmp_path):
    f = _one(_proj(tmp_path, vite="6.4.5"))
    assert f.severity == Severity.MEDIUM and "latent risk" in f.detail and "Patching" not in f.remediation


def test_exposed_patched_is_low(tmp_path):
    f = _one(_proj(tmp_path, scripts={"dev": "vite dev --host 0.0.0.0"}, vite="8.3.7"))
    assert f.severity == Severity.LOW and "Keep the dev server on localhost" in f.remediation


def test_patched_and_local_is_quiet(tmp_path):
    assert _one(_proj(tmp_path, vite="8.4.4")) is None


def test_exposed_version_unknown_is_medium(tmp_path):
    f = _one(_proj(tmp_path, scripts={"dev": "vite --host"}))
    assert f.severity == Severity.MEDIUM and "version not readable" in f.title and "npm ls vite" in f.remediation


def test_old_major_gets_the_move_advice(tmp_path):
    f = _one(_proj(tmp_path, scripts={"dev": "vite --host"}, vite="5.4.10"))
    assert "4.x and 5.x get no fix" in f.remediation


@pytest.mark.parametrize("cmd,exposed", [
    ("vite --host", True), ("vite --host=0.0.0.0", True), ("vite --host 192.168.1.20", True),
    ("vite --host --port 3000", True), ("cross-env X=1 vite serve --host", True),
    ("node ./node_modules/vite/bin/vite.js --host", True),
    ("vite --host localhost", False), ("vite --host 127.0.0.1", False), ("vite --host=::1", False),
    ("vite build --host", False), ("vite preview --host", False), ("vite", False), ("vitest --host", False),
])
def test_script_flags(tmp_path, cmd, exposed):
    f = _one(_proj(tmp_path, scripts={"dev": cmd}, vite="8.3.6"))
    assert f.severity == (Severity.CRITICAL if exposed else Severity.MEDIUM)


@pytest.mark.parametrize("config,sev", [
    ("export default defineConfig({ server: { host: true, port: 5173 } })", Severity.CRITICAL),
    ("export default { server: { port: 5173, host: '0.0.0.0' } }", Severity.CRITICAL),
    ('export default { server: { host: "::" } }', Severity.CRITICAL),
    ("export default { server: { host: process.env.HOST } }", Severity.HIGH),
    ("export default { server: { host: 'localhost' } }", Severity.MEDIUM),
    ("export default { preview: { host: true }, server: { port: 1 } }", Severity.MEDIUM),
    ("export default { server: { port: 1 }, preview: { host: true } }", Severity.MEDIUM),
    ("export default { server: { // host: true\n port: 1 } }", Severity.MEDIUM),
])
def test_config_host(tmp_path, config, sev):
    assert _one(_proj(tmp_path, vite="8.3.6", config=config)).severity == sev


def test_compose_and_devcontainer(tmp_path):
    a = _proj(tmp_path / "a", vite="8.3.6")
    (a / "compose.yaml").write_text("services:\n  web:\n    image: node:22\n    ports:\n      - \"5173:5173\"\n",
                                    encoding="utf-8")
    assert _one(a).severity == Severity.CRITICAL
    b = _proj(tmp_path / "b", vite="8.3.6")
    (b / "compose.yaml").write_text("services:\n  web:\n    ports:\n      - \"127.0.0.1:5173:5173\"\n", encoding="utf-8")
    assert _one(b).severity == Severity.MEDIUM
    c = _proj(tmp_path / "c", vite="8.3.6")
    (c / ".devcontainer").mkdir()
    (c / ".devcontainer" / "devcontainer.json").write_text('{\n  // dev\n  "forwardPorts": [5173],\n}\n',
                                                           encoding="utf-8")
    assert _one(c).severity == Severity.MEDIUM                              # forwardPorts stays on localhost
    (c / ".devcontainer" / "devcontainer.json").write_text('{"appPort": ["5173:5173"]}', encoding="utf-8")
    assert _one(c).severity == Severity.CRITICAL


# ------------------------------------------------------------------ where the version comes from
def test_vite_plus_alias(tmp_path):
    f = _one(_proj(tmp_path, scripts={"dev": "vite --host"}, vite="8.3.0", alias=True, plus="1.5.0"))
    assert f.severity == Severity.CRITICAL and "vite-plus 1.5.0" in f.title       # the alias's version isn't used
    f = _one(_proj(tmp_path / "x", scripts={"dev": "vite --host"}, vite="8.3.0", alias=True, plus="1.6.0"))
    assert f.severity == Severity.LOW


@pytest.mark.parametrize("lock", [
    ("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/vite": {"version": "7.3.5"}}})),
    ("pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n\n  vite@7.3.5:\n    resolution: {}\n\nsnapshots:\n\n  vite@7.3.5(@types/node@22.0.0):\n    dependencies: {}\n"),
    ("pnpm-lock.yaml", "lockfileVersion: 5.4\npackages:\n\n  /vite/7.3.5:\n    x: 1\n  /vite@7.3.5:\n    resolution: {}\n"),
    ("yarn.lock", "# yarn lockfile v1\n\n\nvite@^7.3.0:\n  version \"7.3.5\"\n  resolved \"x\"\n"),
    ("yarn.lock", "__metadata:\n  version: 8\n\n\"vite@npm:^7.3.0\":\n  version: 7.3.5\n  resolution: \"vite@npm:7.3.5\"\n"),
])
def test_lockfiles(tmp_path, lock):
    f = _one(_proj(tmp_path, scripts={"dev": "vite --host"}, lock=lock))
    assert f.severity == Severity.CRITICAL and "vite 7.3.5" in f.title


def test_monorepo_subfolder_uses_root_lock(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "root", "workspaces": ["apps/*"]}', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {"node_modules/vite": {"version": "8.1.6"}}}),
                                                encoding="utf-8")
    _proj(tmp_path / "apps" / "web", scripts={"dev": "vite --host"})
    _proj(tmp_path / "node_modules" / "x", scripts={"dev": "vite --host"}, vite="1.0.0")     # skipped
    fs = devserver.audit_repo(tmp_path)
    assert [(f.severity, f.subject.split(":")[0]) for f in fs] == [(Severity.CRITICAL, "apps/web")]


def test_check_repo_runs_it(tmp_path):
    _proj(tmp_path, scripts={"dev": "vite --host"}, vite="7.3.7")
    assert any(f.rule == "repo.vite-exposed-vulnerable" for f in checkrepo.check(tmp_path))


def test_not_a_vite_project(tmp_path):
    (tmp_path / "package.json").write_text('{"scripts": {"dev": "next dev --hostname 0.0.0.0"}}', encoding="utf-8")
    assert devserver.audit_repo(tmp_path) == []


# ------------------------------------------------------------------ host marks
def _root(tmp_path):
    root = tmp_path / "root"
    home = root / "home" / "dev"
    (home / ".ssh").mkdir(parents=True)
    return root, home


def test_operator_key_is_critical_and_raises_the_rest(tmp_path):
    root, home = _root(tmp_path)
    (home / ".ssh" / "authorized_keys").write_text(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAImine dev@laptop\n"
        f"ssh-ed25519 {devserver.OPERATOR_KEY} dev@laptop\n", encoding="utf-8")
    (root / "etc" / "sudoers.d").mkdir(parents=True)
    (root / "etc" / "sudoers.d" / "99-dev").write_text("dev ALL=(ALL) NOPASSWD:ALL\n", encoding="utf-8")
    (root / "tmp").mkdir()
    (root / "tmp" / ".d.sh").write_text("x", encoding="utf-8")
    fs = devserver.audit_host(home, root=root, user="dev")
    got = sorted((f.severity.name, f.location.replace(str(root), "").replace("\\", "/")) for f in fs)
    assert got == [("CRITICAL", "/home/dev/.ssh/authorized_keys:2"), ("HIGH", "/etc/sudoers.d/99-dev"),
                   ("HIGH", "/tmp/.d.sh")]
    assert "your own account (dev)" in [f for f in fs if "sudoers" in f.location][0].detail


def test_marks_alone(tmp_path):
    root, home = _root(tmp_path)
    (root / "etc" / "sudoers.d").mkdir(parents=True)
    (root / "etc" / "sudoers.d" / "99-dev").write_text("dev ALL=(ALL) NOPASSWD:ALL\n", encoding="utf-8")
    (root / "etc" / "sudoers.d" / "99-ops").write_text("ops ALL=(ALL) ALL\n", encoding="utf-8")       # not the kit's line
    (root / "etc" / "sudoers.d" / "90-cloud-init-users").write_text("ubuntu ALL=(ALL) NOPASSWD:ALL\n", encoding="utf-8")
    (root / "dev" / "shm").mkdir(parents=True)
    (root / "dev" / "shm" / ".kworker").write_bytes(b"\x7fELF")
    (root / "tmp").mkdir()
    (root / "tmp" / ".ls1a").write_text("x", encoding="utf-8")
    fs = devserver.audit_host(home, root=root, user="dev")
    got = sorted((f.severity.name, f.location.replace(str(root), "").replace("\\", "/")) for f in fs)
    assert got == [("HIGH", "/dev/shm/.kworker"), ("MEDIUM", "/etc/sudoers.d/99-dev"), ("MEDIUM", "/tmp/.ls1a")]


def test_home_only_and_clean(tmp_path):
    root, home = _root(tmp_path)
    (root / "tmp").mkdir()
    (root / "tmp" / ".ls1a").write_text("x", encoding="utf-8")
    (home / ".ssh" / "authorized_keys").write_text(f"# ssh-ed25519 {devserver.OPERATOR_KEY} old note\n", encoding="utf-8")
    assert devserver.audit_host(home, root=None) == []                          # commented line, no system paths
    assert [f.location for f in devserver.audit_host(home, root=root)] == [str(root / "tmp" / ".ls1a")]
