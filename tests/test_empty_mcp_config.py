"""An empty MCP config means "no servers yet", not a parse error (sandiego: Antigravity's 0-byte
~/.gemini/config/mcp_config.json showed up as an inventory error and an audit "unreadable" finding)."""
from pathlib import Path

import pytest

from asca import discover
from asca.inventory import collect

BOM = "\ufeff"
VALID = '{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2.4.2"]}}}'


@pytest.mark.parametrize("suffix", [".json", ".jsonc"])
@pytest.mark.parametrize("text", ["", "   \n\t\n", BOM, BOM + "  \n"])
def test_empty_config_is_no_servers(tmp_path, suffix, text):
    p = tmp_path / f"mcp_config{suffix}"
    p.write_text(text, encoding="utf-8")
    assert discover.load_mcp_doc(p) == {}
    assert discover.audit_json_mcp(p) == []


@pytest.mark.parametrize("suffix", [".json", ".jsonc"])
def test_bom_before_valid_json_parses(tmp_path, suffix):
    p = tmp_path / f"mcp{suffix}"
    p.write_text(BOM + VALID, encoding="utf-8")
    assert list(discover.load_mcp_doc(p)["mcpServers"]) == ["fs"]
    assert not [f for f in discover.audit_json_mcp(p) if f.rule == "scanner.parse-error"]


@pytest.mark.parametrize("suffix", [".json", ".jsonc"])
@pytest.mark.parametrize("text", [VALID[:40], "not json at all", BOM + "{"])
def test_broken_config_still_fails_closed(tmp_path, suffix, text):
    p = tmp_path / f"mcp{suffix}"
    p.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        discover.load_mcp_doc(p)
    (f,) = [f for f in discover.audit_json_mcp(p) if f.rule == "scanner.parse-error"]
    assert f.severity.name == "MEDIUM"


def test_empty_toml_and_yaml_are_no_servers(tmp_path):
    for name in ("config.toml", "config.yaml"):
        p = tmp_path / name
        p.write_text("\n", encoding="utf-8")
        assert discover.load_mcp_doc(p) == {}


def test_inventory_empty_antigravity_config_adds_no_error(tmp_path):
    p = tmp_path / ".gemini" / "config" / "mcp_config.json"
    p.parent.mkdir(parents=True)
    p.write_bytes(b"")
    out = collect.Collected()
    collect.mcp_servers([p], None, out)
    assert out.errors == []
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    out2 = collect.Collected()
    collect.mcp_servers([broken], None, out2)
    assert len(out2.errors) == 1


def test_inventory_read_json_empty_and_bom(tmp_path):
    p = tmp_path / "package.json"
    p.write_text("", encoding="utf-8")
    assert collect._read_json(p) == {}
    p.write_text(BOM + '{"name": "x"}', encoding="utf-8")
    assert collect._read_json(p) == {"name": "x"}
