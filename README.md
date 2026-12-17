# CraftedSignal Threat Feed

Commercial threat intelligence feed for the CraftedSignal platform. Translates trending and novel threats into ready-to-use detection rules with tests, MITRE ATT&CK mappings, and IOCs.

## Structure

```
briefs/          YAML threat brief source files (cleartext, gitignored)
output/          Compiled bundle output (encrypted)
site/            Hugo source for feed.craftedsignal.io
```

## Brief format

Each YAML file in `briefs/` is a self-contained threat brief:

- **Metadata**: title, summary, severity, threat actor, tags, references
- **Content**: detailed write-up of the threat (Markdown)
- **Rules**: detection rules with platform-specific queries (SPL, KQL, FalconQL)
- **Tests**: positive and negative test cases per rule
- **TTPs**: MITRE ATT&CK tactic/technique mappings
- **IOCs**: indicators of compromise (IPs, domains, hashes)

## Outputs

Each brief is the source for two artifacts:

1. **Encrypted bundle** - the full brief, AES-256-GCM encrypted, consumed by the CraftedSignal platform.
2. **Public Markdown** - a redacted derivative published at [feed.craftedsignal.io](https://feed.craftedsignal.io). One Markdown file per brief, written by `ti-bot`'s publisher into `site/content/briefs/`. Hugo builds and deploys via the `Site Deploy` workflow.

### Public surface

The public derivative includes:

- `slug`, `title`, `description` (the summary), `published_at`
- `type` (threat / coverage / advisory / rumour) and `severity` (critical → low; rumour for unverified)
- `tags`, `references`
- `actors`, `vendors`, `products`, `affected_os`
- `exploited` (true when active exploitation observed)
- MITRE ATT&CK mappings (`mitre_ttps[]`)
- CVE references (`cves[]`: id, EPSS, CVSS, KEV)
- The full `content` body (rendered by Hugo)
- Per-rule metadata: title, description, platform, severity, MITRE tactics/techniques, data sources
- IOCs (type + value) and aggregate `ioc_counts`

The redacted fields - never included in the public output:

- Detection rule **queries** (the operational logic)
- Rule **tests** (real TTP samples)
- Internal **priority scoring** fields
- Anything outside the whitelisted set above

Brief authors should write `summary` and `content` assuming everything except the explicitly-withheld fields above is publicly indexable.

Subscribers can filter the public feed by any of the published fields and receive matching briefs by email, Slack, or Microsoft Teams via the [subscription form](https://feed.craftedsignal.io/subscribe/) ([ti-bot/cmd/notifier](https://github.com/CraftedSignal/ti-bot/tree/main/cmd/notifier)).

## Build

All Go tools, compiler code and subscription-service code live in [ti-bot](https://github.com/CraftedSignal/ti-bot). This repository owns the content, encrypted release artifacts and Hugo static website. The Site Deploy workflow downloads only a public validator binary, verifies its committed SHA256/size/source revision in `.github/tooling/feedcheck.json`, then runs it from this checkout. Public PR runners need no private repository access. Git history and rename validation remain local to this repository.

Both PR and production site builds install Hugo from the official image pinned by tag and digest in `site/tools/hugo/Dockerfile`. Dependabot checks that Dockerfile for updates; the builds extract and verify the image's Hugo binary before using it. For local builds, use the same Hugo version and Node.js 24.

The footer links to a shared deployment-details page, which works without JavaScript. JavaScript also fetches the details for display in the footer without reusing the browser's HTTP cache. Intermediary caches may delay updates to either response, and the details do not identify the build of a separately cached page.

The main branch requires `Static Site Contracts`, Site Deploy `validate`, `Analyze Website`, `Dependency Review` and `Secret Scanning`. These replace the old feed Go checks; Go tests, lint, formatting, module hygiene and vulnerability checks belong to ti-bot. Keep repository rules aligned with these workflow job names when changing CI.

### Held briefs

The production Site Deploy validates every brief changed since the last successful production run. A brief that fails is **held back** instead of stopping the deploy: the site is built without its failing version (the deployed version stays when there was one, otherwise the brief is not published), everything else deploys, and the run stays green. `.github/scripts/hold-invalid-briefs.py` does this; the `validate` job for pull requests is unchanged and still rejects any failing brief.

- **State.** The last job of a production run publishes the artifact `held-briefs` (`held-briefs.json`, `held-briefs.md`, kept 90 days), and only when every other job of that run succeeded. The next run reads the list of the newest such run, revalidates every held brief on its own against the base it was first held at, and releases it as soon as it validates (the bot amended it, or the validator pin changed). A list that does not describe the commit being built on is refused, because a brief held since then would be deployed.
- **Alert.** One issue labelled `held-brief` shows the held briefs and the validator's message. Its text is the current list; a comment is added when the list changes, and the issue is closed when nothing is held. The issue is updated before subscribers are told about the batch.
- **Guards.** More than 3 briefs newly failing in one run, or more than 10 held in total, fails the run as before: that points to a validator or pin problem, not a bad brief. A STIX failure always fails the run; STIX files are never held. A held path outside `site/content/briefs/*.md`, an unreadable state, or a validator that exits with anything other than 0 or 1 also fails the run. So does a failing brief whose file name has characters other than letters, digits, `.`, `_` and `-`, a rename of a held brief, a new brief at the old path of a held rename, and a held brief whose base commit is no longer in the repository: in these cases the deployed version cannot be kept safely.
- **Missing or stale state.** If the previous run used the gate but its list is missing, expired or refused, the run fails rather than guess. After confirming that nothing is held, run Site Deploy by hand with `assume_no_held_briefs` set; that run starts from an empty list.
- **Known limit.** Only brief files are held. A held brief's STIX objects, `output/*` files and release assets may already be published.

Operator steps: read the issue, then either have the bot amend the brief through its normal path, or fix the validator pin in `.github/tooling/feedcheck.json`. The next production run releases the brief and comments on the issue.

Build `feedgen` from a reviewed ti-bot checkout and `feedcheck` from a released [threat-bot](https://github.com/CraftedSignal/threat-bot) commit, then run them **from this feed checkout**:

```bash
/path/to/feedgen -public-key <ed25519-hex> -briefs ./briefs -out ./output/bundle.json
/path/to/feedcheck --base-ref BASE_SHA site/content/briefs/example.md
/path/to/feedcheck --generated-site site/public
```

The release workflow and platform download URLs remain in this repository. See [ti-bot's tooling instructions](https://github.com/CraftedSignal/ti-bot/blob/main/docs/feed-tooling.md) for the `feedgen` binary and notifier image builds.

The validator `feedcheck` is built from threat-bot, the service that writes the briefs, so the bot and this repository's gate share one copy of the feed rules. `.github/tooling/feedcheck.json` pins the binary by source commit and digest; it is a verbatim copy of the manifest that threat-bot's release script generates. [threat-bot's release notes](https://github.com/CraftedSignal/threat-bot/blob/main/docs/releases.md#feed-validator-release) describe how to publish a validator and update the pin. After a bot release that changes the feed rules, publish the validator from the same commit and update the pin; until then a brief the older validator rejects is held back (see "Held briefs").

Options:

| Flag | Description |
|------|-------------|
| `-public-key` | Ed25519 public key (64 hex chars). Also reads `PUBLIC_KEY` env var. |
| `-briefs` | Directory containing YAML brief files. Default: `briefs` |
| `-out` | Output path for encrypted bundle. Default: `output/bundle.json` |
| `-version` | Bundle version. Defaults to `YYYY.MM.DD.<git-sha>` |
| `-max-age-days` | Exclude briefs older than N days. Default: ~5 years |

## Adding a brief

1. Create a new YAML file in `briefs/` following the naming convention: `YYYY-MM-DD-<slug>.yaml`
2. Fill in metadata, content, rules (with tests), TTPs, and IOCs
3. Run `feedgen` to compile and verify
4. The platform fetches the updated bundle automatically

### Brief titles

For a brief about one software product, start the title with the recognizable
vendor and product name, then state the specific issue or observed behavior.
Put a CVE identifier at the end when one is central to the brief:

`Apache Struts: File upload remote code execution (CVE-2024-53677)`

For a campaign or incident spanning products, lead with the actor or campaign
and the activity. Avoid starting software advisories with a CVE, severity,
"vulnerability in", or an acronym such as RCE; severity and CVE are already
shown separately in the feed. Keep the title stable when enriching a brief.
Before publishing a new brief, search existing titles and CVE IDs for the same
issue. Add new evidence to an existing brief when it covers the same event;
create a separate brief only when the detection question is materially different.
