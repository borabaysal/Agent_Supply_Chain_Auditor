# Releasing to PyPI

asca is published as [`agent-supply-chain-auditor`](https://pypi.org/project/agent-supply-chain-auditor/). The name
`asca` was already taken on PyPI. The installed command is still `asca`.

Releases come only from `.github/workflows/release.yml`, run on a version tag. Nobody uploads by hand, and no PyPI
token is stored anywhere: PyPI trusts this repository's workflow through OpenID Connect (trusted publishing).

## One-time setup (Bora)

1. Create accounts on [pypi.org](https://pypi.org/account/register/) and
   [test.pypi.org](https://test.pypi.org/account/register/) (they are separate) and turn on 2FA on both.
2. On each site, add a **pending trusted publisher** under *Your account → Publishing*:
   - PyPI project name: `agent-supply-chain-auditor`
   - Owner: `borabaysal`, repository: `Agent_Supply_Chain_Auditor`
   - Workflow name: `release.yml`
   - Environment: `pypi` on pypi.org, `testpypi` on test.pypi.org
3. In the GitHub repo, *Settings → Environments*, create `testpypi` and `pypi`. For `pypi`, add yourself under
   **Required reviewers** and limit deployment to tags matching `v*`. Then nothing reaches PyPI until you approve
   that run.

## Each release

1. Bump the version in **both** `pyproject.toml` and `asca/__init__.py` in a PR. A test fails if they differ. Add
   `docs/releases/<tag>.md`, starting with `# asca <tag>`: the version check stops the workflow without it. Its
   upgrade lines must cover pinned installs (TESTING.md's checked install pins the version, and `uv tool upgrade`
   then says "Nothing to upgrade"): name `V=<version>` and `@latest`, as v0.14.0's notes do. The check enforces this
   from v0.13.0 on.
2. After it's merged, tag the merged `main` and push the tag:
   `git checkout main && git pull && git tag v0.17.0 origin/main && git push origin v0.17.0`.
   Tagging `origin/main` matters: a tag on a local `main` that wasn't pulled points at the previous release, and the
   version check stops the workflow.
3. The workflow then:
   - checks that the tag, `pyproject.toml` and `asca.__version__` agree (`scripts/release_check.py`);
   - builds the sdist and wheel once;
   - installs the wheel with `uv tool install` and compares it with `python -m asca` command by command
     (`scripts/parity_check.py`);
   - attaches GitHub build provenance to the files;
   - publishes to **TestPyPI**;
   - installs from TestPyPI on Linux, macOS and Windows and runs `asca --version`, `asca demo` and `asca doctor`;
   - waits for your approval on the `pypi` environment, then publishes the **same files** to PyPI. The publish
     action adds PyPI attestations (PEP 740);
   - creates the GitHub release `asca <tag>` with `docs/releases/<tag>.md` (without its heading) as the text and the
     same files attached (`scripts/release_notes.py`). It's marked **Latest** only when the tag is the highest
     version. This job alone gets `contents: write`.

A version number can't be reused on PyPI, even after you delete it there. If something fails after the TestPyPI
step, fix it, bump to the next version and tag again.

## Refreshing the malware-advisory snapshot

`asca/data/mal_advisories.json` (the `--no-mal-snapshot` check) is data, refreshed by hand before a release or when a
malicious agent package is in the news:

1. From a worktree of `main`: `GITHUB_TOKEN=<read-only token> python3 scripts/refresh_mal_advisories.py`. It streams
   OSV's `npm` and `PyPI` `all.zip` exports (about 225 MB and 40 MB in Dec 2026; refused above 1 GiB), keeps the
   `MAL-*` records whose package name matches the script's name lists, then pages through GitHub's
   `GET /advisories?type=malware` for both ecosystems (about 20 to 25 minutes with a token; skipped without one).
   With zips you already downloaded: `--from-dir DIR` (`DIR/npm.zip`, `DIR/PyPI.zip`). `--github-json FILE` saves
   the GitHub rows after fetching and reads them back on the next run instead of fetching again; it holds the rows
   that passed the name filter in force when it was written, so delete it after changing the lists.
   The name lists (`agent_related` in the script; the JSON's `filter` header repeats them):
   - `AGENT_TOKENS` (`mcp`, `claude`, `agent`, `skill`, `llm`…) and `AI_TOOL_BRANDS` (AI coding tools, agents and
     model APIs whose names aren't ordinary words: `codebuff`, `opencode`, `kilocode`, `roocode`, `openclaw`,
     `modelcontext` for misspellings of `@modelcontextprotocol`, `ollama`, `gpt`…): kept when a name token starts or
     ends with one;
   - `AI_TOOL_WORDS` (short or common-word brands: `cline`, `aider`, `replit`, `lovable`…) and `FAKE_TOOL_BRANDS`
     (names an operator made up for fake AI CLIs, from a primary write-up: `orbitron`): kept only as a whole token;
   - two adjacent tokens joined (`roo-code`, `kilo-code`, `open-router`) are compared exactly with every brand.
   Before adding a name, run the new filter over the downloaded zips and read every name it adds: a common word
   (`roo` matches `room`/`root`, `kilo` the NATO-alphabet spam names, `goose` `mongoose`) belongs in no list, or in
   `AI_TOOL_WORDS` only if its whole-token hits are all AI tools. The snapshot holds published advisories only: a
   package a write-up names without an advisory stays out.
2. Check the summary line it prints (count per ecosystem, file size; keep it under 1 MB) and `git diff --stat`. The
   header names the generated date, sources, licences (Apache-2.0 for OpenSSF data, CC-BY-4.0 for GitHub's) and the
   attribution text; keep the README's Attribution line in step if a source changes.
3. Run `tests/test_mal_advisory_snapshot.py` and regenerate the demo reports, then open a PR with the counts.

## Checking a release

- PyPI shows the attestations on each file's page ("Provenance").
- GitHub build provenance: `gh attestation verify <file> --repo borabaysal/Agent_Supply_Chain_Auditor`.
- PyPI attestation, without downloading anything first: `uvx pypi-attestations verify pypi --repository
  https://github.com/borabaysal/Agent_Supply_Chain_Auditor pypi:agent_supply_chain_auditor-<version>-py3-none-any.whl`.
- Bump the `V=` lines in [TESTING.md](../TESTING.md) with the version (each section 2 block sets it; a test checks them).

## What stays the same

Publishing is optional and changes nothing in the program. `git clone` + `python3 -m asca` keeps working with the
standard library only. The package has no dependencies (a test checks `dependencies = []`). Every subcommand and
option is the same in both forms, and the `install-parity` CI job checks that on Linux, macOS and Windows for every
PR.
