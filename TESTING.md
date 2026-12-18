# Testing or reviewing asca

Thanks for taking a look. This page is for two kinds of people:

- **Testers**: run asca on your own machine and tell me what made sense and what didn't.
- **Code reviewers**: read the code and tell me what's wrong with it.

asca reads your agents' config files, chat history and API key locations. Be suspicious of any tool like that,
including this one, and of anyone who asks you to run it. You don't have to trust me: every step below can be checked,
and you can stop at any of them.

Everything happens in public: this page, the code, the releases and the [feedback form](#4-tell-me-what-you-found).
Nobody should ask you to send results by private message.

## 1. What asca does and never does

Read it first: the [Safety properties](README.md#safety-properties-of-the-auditor-itself) and the
[security policy](SECURITY.md). In short:

- **It only reads.** Config folders of the agents on your machine (Claude Code, Codex, Cursor, Hermes, Gemini CLI,
  Antigravity and others), their saved chats, MCP server settings, IDE extensions, startup entries, and the `.git`
  folders of repos you point it at with `--repos`. The [What it checks](README.md#what-it-checks) table lists everything.
- **It never runs what it scans.** No `git`, no `npm`, no scanned program. `.git/config` is read as text.
- **It never prints your secrets.** A leaked key is shown as its first 4 characters, its length and a short hash.
- **It makes no network calls** unless you turn on an online option (they're listed under
  [Requirements](README.md#requirements)).
- **It writes one report**, `asca-report.md` and `asca-report.json` in the folder you run it from, readable only by you.
  Nothing is uploaded anywhere.
- **It has no dependencies.** It's Python standard library only. The package holds Python source and metadata, no
  compiled code.

## 2. Check the package before you run it

**Optional.** This is for people who want to check the package signature before installing. Just want to try it?
Skip to [section 3](#3-try-it-without-trusting-it-then-for-real).

Every release is built and uploaded by this repo's
[release workflow](.github/workflows/release.yml) on GitHub Actions, not from anyone's laptop. Each file carries two
signed statements of where it was built: a PyPI attestation and a GitHub build provenance. Checking either one proves
the file came from that workflow in this repo. PyPI never lets a file be replaced under the same name, so the file you
check is the file you install.

**What it doesn't prove:** that the code is safe. An attestation proves where a file was built, not what's in it. In
December 2026 an attacker pushed code with a maintainer's account and zotero-mcp-server's own workflow published it
with a valid attestation ([StepSecurity](https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised)). The
same would pass this check here. What this repo adds: the PyPI upload waits in a protected `pypi` environment until
the owner approves it ([releasing](docs/releasing.md)), and the attestation names that environment (zotero-mcp's
said `null`), so a pushed tag alone publishes nothing. Someone holding the owner's GitHub account could still approve
it. For more than that, read the code (below), or compare the wheel with the tagged source.

Each block below is meant to be pasted whole into a terminal (bash or zsh, including the macOS default). Its first
line sets the version to check, `V=0.14.0`; to check another release, change that line (the versions are on
[PyPI](https://pypi.org/project/agent-supply-chain-auditor/)). The commands are joined with `&&`, so nothing is
installed if a check fails.

**With uv** (the [README's install method](README.md#a-install-the-asca-command-no-git-no-system-python)):

```bash
V=0.14.0
uvx pypi-attestations verify pypi --repository https://github.com/borabaysal/Agent_Supply_Chain_Auditor \
  pypi:agent_supply_chain_auditor-$V-py3-none-any.whl &&
uv tool install --python 3.12 agent-supply-chain-auditor==$V
```

A good check prints a line starting with `OK:` and the file name, then uv installs it.

This installs an exact version, and uv remembers the pin: a later `uv tool upgrade agent-supply-chain-auditor`
prints "Nothing to upgrade" and keeps this version. To move to a new release, run the block again with the new
version on its `V=` line (each release's notes say which). Or, if you'd rather not check each release, remove the pin
once with `uv tool install --python 3.12 agent-supply-chain-auditor@latest`; after that `uv tool upgrade` works.

**With pip, checking the exact file you install:**

```bash
V=0.14.0
python3 -m pip download --no-deps -d asca-check agent-supply-chain-auditor==$V &&
uvx pypi-attestations verify pypi --repository https://github.com/borabaysal/Agent_Supply_Chain_Auditor \
  asca-check/agent_supply_chain_auditor-$V-py3-none-any.whl &&
pipx install asca-check/agent_supply_chain_auditor-$V-py3-none-any.whl
```

To install that file with uv instead of pipx, replace the last line with
`uv tool install asca-check/agent_supply_chain_auditor-$V-py3-none-any.whl`.

Already installed asca with uv, for example with the block above? Then pipx warns `File exists … Not modifying` for
each command and the uv copy stays the one that runs. That's harmless; `pipx uninstall agent-supply-chain-auditor`
removes the extra copy, and `rm -r asca-check` the downloaded file.

The same check with the GitHub CLI (needs `gh auth login`), on the file downloaded above:

```bash
V=0.14.0
gh attestation verify asca-check/agent_supply_chain_auditor-$V-py3-none-any.whl \
  --repo borabaysal/Agent_Supply_Chain_Auditor
```

`pypi-attestations` is the Python Packaging Authority's verifier. If it can't find a signature from this repo, or the
file was changed by even one byte, it prints "Verification failed" and you should stop.

Either way you installed an exact version, so upgrade commands won't move past it (pipx installed a file, so
`pipx upgrade` has nothing newer to look at). To upgrade, check the new version the same way and install it again.

The wheel is a zip file of plain Python: `unzip -l asca-check/*.whl` lists it, and you can read any file in it.

**Or read the code you run.** Clone the repo and run it with `python3 -m asca` instead
([Install B](README.md#b-from-a-git-clone)). It needs git and Python 3.10+, nothing else.

## 3. Try it without trusting it, then for real

**Fake data first.** `asca demo` builds a fake home folder in a temp directory, plants fake problems in it, scans it
and deletes it. Nothing real is read ([details](README.md#try-it-first-asca-demo)).

```bash
uvx --from agent-supply-chain-auditor asca demo
```

`uvx` runs it once in a throwaway environment and installs nothing.

**Inside a container**, if you use Docker. The container can't see your files, so this shows only the demo:

```bash
docker run --rm python:3.12-slim sh -c 'pip install -q --root-user-action=ignore --disable-pip-version-check agent-supply-chain-auditor && asca demo'
```

The demo reports FAIL on purpose: it plants problems and should find every one. The end of its output lists each
planted problem with ✅ when asca found it.

**Then your own machine:**

```bash
asca doctor
asca --repos ~/Projects
```

`asca doctor` shows what asca can see: agents, chat history and repos, without paths, names or keys. The second line
is the scan: point `--repos` at the folder that holds your repos. It scans every repo under that folder; your whole home
folder works, but takes longer.

## 4. Tell me what you found

Use the [tester feedback form](https://github.com/borabaysal/Agent_Supply_Chain_Auditor/issues/new?template=tester-feedback.yml).
It's a public GitHub issue, so share only what's safe to make public:

| Share | Don't share |
|---|---|
| The full `asca doctor` output (it has no paths, names or keys) | The report files (`asca-report.md`, `asca-report.json`) |
| The two summary lines: `asca <version>: PASS/FAIL …` and `critical=… high=…` | Paths, usernames, host names, repo or project names |
| Each finding's severity and rule ID (below), or its title with any `name` in backticks replaced by `<name>` | Anything that looks like a key, even with asca's masking |

Finding titles can name your MCP servers, skills or repos. To list only severities and rule IDs, which are the same on
every machine, write the report to your temp folder, print those two fields from it, then delete it.

macOS and Linux:

```bash
asca --repos ~/Projects -o /tmp/asca-report
python3 -c 'import json; [print(f["severity"], f["rule"]) for f in json.load(open("/tmp/asca-report.json"))["findings"]]'
rm /tmp/asca-report.json /tmp/asca-report.md
```

Windows (PowerShell, no Python needed):

```powershell
asca --repos $HOME\Projects -o $env:TEMP\asca-report
(Get-Content $env:TEMP\asca-report.json -Raw | ConvertFrom-Json).findings | ForEach-Object { "$($_.severity) $($_.rule)" }
Remove-Item $env:TEMP\asca-report.json, $env:TEMP\asca-report.md
```

From a git clone, use `python3 -m asca` (Windows: `py -m asca`) instead of `asca`.

Would you rather not post at all? That's fine: tell me only whether it worked and how long it took.

## Reviewing the code

Read anything. The parts that matter most for safety:

- [`asca/gitconfig.py`](asca/gitconfig.py): reads `.git/config` without running git.
- [`asca/model.py`](asca/model.py): `redact()`, how secrets are masked before anything is printed.
- [`asca/sessions.py`](asca/sessions.py): how chat history is searched.
- [`tests/`](tests): for example, the tests that block process spawning and check that nothing ran.

Report what you find with the
[code review form](https://github.com/borabaysal/Agent_Supply_Chain_Auditor/issues/new?template=code-review.yml).
**A security bug**, such as a way to make asca run something it scans, leak a secret into its output, or pass a
config it couldn't read, should go through GitHub's private
[Report a vulnerability](https://github.com/borabaysal/Agent_Supply_Chain_Auditor/security/advisories/new) instead
([SECURITY.md](SECURITY.md)).
