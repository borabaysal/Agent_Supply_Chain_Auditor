"""CircleCI's MCP server run without request authentication (``mcp.circleci-shared-token``). Config text only.

``@circleci/mcp-server-circleci`` has a remote HTTP mode (``start=remote``) for teams. In its "shared token" mode
(``REQUIRE_REQUEST_TOKEN=false``) the org's CircleCI token lives on the server and callers present no credential, so
anyone who reaches the port acts as that token, including ``run_pipeline`` with arbitrary config: code execution in CI
with its secrets and OIDC identity (GHSA-xv5j-cwgj-22r4 / CVE-2026-95858). Request tokens are required by default
since 0.16.1; 0.19.2 also refuses to start shared-token mode on a non-loopback address unless
``MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS=true``. So one env line still undoes the fix on a patched version.

The rules mirror the server's own code (``src/lib/auth/extractToken.ts`` and ``networkExposure.ts`` at 0.21.0):
``REQUIRE_REQUEST_TOKEN`` turns auth off only when it is exactly ``false``; the opt-in is exactly ``true``; remote mode
is exactly ``start=remote``; ``MCP_BIND_HOST`` defaults to ``0.0.0.0``; loopback is ``localhost``, ``::1`` and
``127.x.x.x`` (also ``::ffff:127.x.x.x``).

| Situation | Severity |
|---|---|
| shared-token mode, remote, published on all interfaces (compose ``ports``, ``docker run -p`` without an address, ``network_mode: host``) or listening on the network outside a container | critical / high |
| shared-token mode, remote, in a container that isn't published or is published on loopback only, or bound to loopback | medium |
| shared-token mode on a non-loopback address without the opt-in, on 0.19.2+ (the server refuses to start) | low; medium when the version can't be read (older versions start) |
| ``REQUIRE_REQUEST_TOKEN=false`` without ``start=remote`` (stdio ignores it) | low |
"""
from __future__ import annotations

import re

from .model import Finding, Severity

RULE = "mcp.circleci-shared-token"
ADVISORY = "https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-xv5j-cwgj-22r4"
DOCS = "https://circleci.com/docs/guides/toolkit/circleci-mcp-overview/"
GATE = "0.19.2"                          # refuses non-loopback shared-token mode without the opt-in
_LOOPBACK = re.compile(r"^(?:::ffff:)?127\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


def is_circleci(text: str) -> bool:
    return "mcp-server-circleci" in text.lower()


def loopback(bind: str | None) -> bool:
    """networkExposure.ts isLoopbackBindHost: empty/unset means all interfaces."""
    host = (bind or "").strip().lower()
    host = host[1:] if host.startswith("[") else host
    host = host[:-1] if host.endswith("]") else host
    if not host:
        return False
    return host in ("localhost", "::1") or bool(_LOOPBACK.match(host))


def finding(where: str, name: str, env: dict, *, version: str | None, exposure: str) -> Finding | None:
    """exposure: 'published' (all interfaces), 'network' (a process listening on the host), 'contained' (container
    not published, or published on loopback only)."""
    from . import agentvers
    if str(env.get("REQUIRE_REQUEST_TOKEN", "")).strip() != "false":
        return None
    remote = str(env.get("start", "")).strip() == "remote"
    bind = env.get("MCP_BIND_HOST") or "0.0.0.0"
    ack = str(env.get("MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS", "")).strip() == "true"
    gated = None if not version else not agentvers.in_range(version, f"< {GATE}")   # True: 0.19.2+ startup check
    ver = f" {version}" if version else ""
    base = (f"`REQUIRE_REQUEST_TOKEN=false` is CircleCI's \"shared token\" mode: the server holds the org's CircleCI "
            f"token and callers present no credential, so anyone who reaches `/mcp` acts as that token, including "
            f"`run_pipeline` with arbitrary pipeline config (code execution in your CI, with its secrets and OIDC "
            f"identity; {ADVISORY}). The Host/Origin check is not authentication.")
    fix = ("Set `REQUIRE_REQUEST_TOKEN=true` (the default) and have each developer send their own token, or move to "
           f"CircleCI's hosted MCP server: CircleCI has deprecated this package ({DOCS}). If you keep shared-token "
           "mode, bind it to 127.0.0.1 or put an authenticating proxy in front, and run 0.19.2 or later.")
    if not remote:
        sev, why = Severity.LOW, ("`start=remote` isn't set here, so the server runs over stdio and ignores it; it "
                                  "takes effect as soon as someone switches this config to remote mode.")
    elif loopback(bind):
        sev, why = Severity.MEDIUM, (f"It listens on loopback (`MCP_BIND_HOST={bind}`), so only this machine's "
                                     f"processes reach it, but any of them can use the token.")
    elif not ack and gated:
        sev, why = Severity.LOW, (f"Version{ver} refuses to start this way (non-loopback bind without "
                                  f"`MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS=true`), so this config fails closed.")
    elif not ack and gated is None:
        sev, why = Severity.MEDIUM, (f"It binds {bind}. 0.19.2 and later refuse to start that way without "
                                     f"`MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS=true`; older versions serve it to "
                                     f"the network (CVE-2026-95858), and the version isn't readable here.")
    else:
        how = ("`MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS=true` accepts the risk explicitly" if ack else
               f"version{ver} predates 0.19.2's startup check (CVE-2026-95858)")
        if exposure == "published":
            sev, where_txt = Severity.CRITICAL, "and the port is published on all interfaces"
        elif exposure == "network":
            sev, where_txt = Severity.HIGH, f"and the server listens on {bind}"
        else:
            sev, where_txt = Severity.MEDIUM, ("but the container isn't published beyond this machine (other "
                                               "containers on its network still reach it)")
        why = f"It binds {bind}: {how}, {where_txt}."
    return Finding(
        rule=RULE, category="mcp", severity=sev,
        title=f"CircleCI MCP server `{name}`{ver} runs without request authentication (`REQUIRE_REQUEST_TOKEN=false`)"
              + ("" if remote else " in its config"),
        location=where, subject=f"{name}:REQUIRE_REQUEST_TOKEN",
        detail=base + " " + why, remediation=fix)


def docker_env_and_ports(argv: list[str]) -> tuple[dict, list[str]]:
    """`-e K=V` / `--env K=V` values and `-p` / `--publish` values from a docker/podman run line."""
    env, ports = {}, []
    i = 0
    while i < len(argv):
        a = argv[i]
        val = None
        for flag, kind in (("-e", "e"), ("--env", "e"), ("-p", "p"), ("--publish", "p")):
            if a == flag and i + 1 < len(argv):
                val, i = (kind, argv[i + 1]), i + 1
            elif a.startswith(flag + "=") and flag.startswith("--"):
                val = (kind, a.split("=", 1)[1])
        if val:
            kind, v = val
            if kind == "e" and "=" in v:
                k, x = v.split("=", 1)
                env[k] = x
            elif kind == "p":
                ports.append(v)
        i += 1
    return env, ports


def audit_launch(location: str, name: str, argv: list[str], env: dict | None) -> list[Finding]:
    """An MCP client config entry (command + args + env)."""
    if not argv or not is_circleci(" ".join(argv)):
        return []
    from . import aistack, mcp, mcpvers
    merged = dict(env or {})
    exe = argv[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    container = exe.split(".")[0] in ("docker", "podman") and "run" in argv[1:]
    version = None
    if container:
        denv, ports = docker_env_and_ports(argv[1:])
        merged.update(denv)
        image = mcp._docker_image(argv[argv.index("run") + 1:]) or ""
        version = aistack._tag_version(image)
        scopes = [sc for p in ports for sc, _ in aistack.port_scopes(p, {})]
        net = "--network=host" in argv or ("--network" in argv and argv[argv.index("--network") + 1:][:1] == ["host"])
        exposure = "published" if ("all" in scopes or net) else "contained"
    else:
        launch = mcpvers.pinned_launch(argv)
        version = launch["version"] if launch else None
        exposure = "network"
    merged = {str(k): str(v) for k, v in merged.items() if v is not None}
    f = finding(location, name, merged, version=version, exposure=exposure)
    return [f] if f else []
