"""ARTEX in aistack (Jack's suggestion #4): vulnerable versions and a published panel."""
from pathlib import Path

import pytest

from asca import aistack
from asca.model import Severity

# Shapes copied from ARTEX's own docker-compose.yml (v0.7.0/v0.7.1) and docker-compose.ghcr.yml (v0.7.1).
LOCAL = """services:
  postgres:
    image: postgres:16-alpine
  artex:
    build:
      context: .
      args:
        ARTEX_VERSION: ${ARTEX_VERSION:-dev}
    image: artex:local
    ports:
      - "${ARTEX_BIND_ADDR:-127.0.0.1}:8787:8787"
      - "127.0.0.1:8788:8788"
  artex-runner:
    image: artex-runner:local
"""
GHCR = """services:
  artex:
    image: ghcr.io/baarai/artex:${ARTEX_IMAGE_TAG:-0.7.1}
    ports:
      - "${ARTEX_BIND_ADDR:-127.0.0.1}:8787:8787"
  artex-runner:
    image: ghcr.io/baarai/artex-runner:${ARTEX_IMAGE_TAG:-0.7.1}
"""
GOMOD = "module github.com/Autumn-27/artex\n\ngo 1.26.11\n"


def checkout(tmp_path, version: str | None, compose=LOCAL, env: str | None = None, gomod=GOMOD) -> Path:
    d = tmp_path / "home" / "tools" / "ARTEX"
    d.mkdir(parents=True)
    (d / "docker-compose.yml").write_text(compose)
    (d / "go.mod").write_text(gomod)
    if version:
        (d / "CHANGELOG.md").write_text(f"# Changelog\r\n\r\n## [Unreleased]\r\n\r\n## [{version}] - 2026-11-21\r\n\r\n"
                                        f"## [0.6.0] - 2026-11-12\r\n")
    if env is not None:
        (d / ".env").write_text(env)
    return tmp_path / "home"


def run(home):
    return aistack.audit(home, {}, root=home, env={})


def by_rule(fs, rule):
    return [f for f in fs if f.rule == rule]


@pytest.mark.parametrize("v,hit", [("0.7.0", True), ("0.6.0", True), ("0.7.1", False), ("0.8.0", False)])
def test_local_build_version_from_checkout(tmp_path, v, hit):
    fs = by_rule(run(checkout(tmp_path, v)), "aistack.vulnerable-version")
    if hit:
        (f,) = fs
        assert f.severity == Severity.CRITICAL and f.title == f"ARTEX {v} has GHSA-9fqx-7xv3-gj58"
        assert "endorlabs.com" in f.detail and "0.7.1" in f.remediation
    else:
        assert fs == []


def test_not_artex_without_go_mod_module(tmp_path):
    assert by_rule(run(checkout(tmp_path, "0.7.0", gomod="module example.com/other\n")),
                   "aistack.vulnerable-version") == []


def test_ghcr_image_tags(tmp_path):
    home = checkout(tmp_path, "0.7.1", compose=GHCR, env="ARTEX_IMAGE_TAG=0.7.0\n")
    (f,) = by_rule(run(home), "aistack.vulnerable-version")
    assert f.title == "ARTEX 0.7.0 has GHSA-9fqx-7xv3-gj58"           # the image tag wins over the checkout
    assert by_rule(run(checkout(tmp_path / "b", "0.7.0", compose=GHCR)), "aistack.vulnerable-version") == []


def test_runner_image_is_not_the_panel():
    assert aistack.product_of("artex-runner:local") is None
    assert aistack.product_of("ghcr.io/baarai/artex-worker:0.7.0") is None
    assert aistack.product_of("artex:local") == aistack.product_of("ghcr.io/baarai/artex:0.7.1") == "ARTEX"


def test_panel_published_on_all_interfaces(tmp_path):
    assert by_rule(run(checkout(tmp_path, "0.7.1", env="ARTEX_BIND_ADDR=127.0.0.1\n")), "aistack.port-exposed") == []
    (f,) = by_rule(run(checkout(tmp_path / "b", "0.7.1", env="ARTEX_BIND_ADDR=0.0.0.0\n")), "aistack.port-exposed")
    assert "ARTEX" in f.title and "ARTEX_BIND_ADDR=127.0.0.1" in f.remediation
