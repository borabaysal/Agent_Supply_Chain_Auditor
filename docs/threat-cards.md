# Daily agent threat cards

`asca post --feeds` lists new reports from four feeds that fit an asca topic, each with the checks that illustrate
it and the `asca post` incident template to start from. A scheduled agent can turn the cards into post drafts for a
person to review. Nothing is ever published automatically.

| Feed | URL |
|---|---|
| SOCRadar blog | `https://socradar.io/feed/` |
| Bitdefender Labs | `https://www.bitdefender.com/blog/api/rss/labs/` |
| Cloud Security Alliance blog | `https://cloudsecurityalliance.org/blog/feed` |
| CSA AI Safety Labs research notes | `https://labs.cloudsecurityalliance.org/research/` (HTML index; the site has no research feed) |

## Hermes cron job

The script (`~/scripts/asca_threat_cards.sh` in the Hermes home) runs the feeds command; its output goes into the
job's prompt:

```bash
#!/usr/bin/env bash
cd /workspace/projects/Agent_Supply_Chain_Auditor || exit 1
mkdir -p /opt/data/work/threat-cards
SSL_CERT_FILE=/etc/ssl/cert.pem .venv/bin/python -m asca post --feeds --format json \
  --state /opt/data/work/threat-cards/seen.json
```

Job (Hermes cron `5b802424a08a`, "asca daily threat cards"): daily at 08:00 UTC, delivered to Telegram, toolsets web/terminal/file. Its prompt:

> You draft asca threat cards for Bora's review. The script output above is JSON from `asca post --feeds`: new
> reports with `title`, `url`, `source`, `topics`, `rules` and `template`. If `cards` is empty, reply only
> "No new agent threat cards today." Otherwise pick at most 3 cards that describe a real attack, vulnerability or
> campaign affecting AI agents, MCP, developer tools or self-hosted AI (skip product announcements, webinars and
> generic news). For each: read the article (web_extract on `url`) and write one factual sentence on what happened,
> citing only what the article says. If the card has a `template`, run
> `cd /workspace/projects/Agent_Supply_Chain_Auditor && .venv/bin/python -m asca post <template> --format json` and
> use its `finding_block` as the sample finding; otherwise name the asca rules from `rules` that apply and say a new
> incident template is needed. Write an X post (at most 280 characters, the link counts as 23) and a three-line
> LinkedIn post, each linking the source. Save everything to `/opt/data/work/threat-cards/<YYYY-MM-DD>.md` and reply
> with the drafts and the file path. Never post anything anywhere, never invent numbers or quotes, and mark any
> claim you couldn't confirm in the article as unconfirmed.
