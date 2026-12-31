---
brief_id: brief-2026-12-31-vite-plus-shell-completion-rce-ghsa-h9gv-f842-2hfx
event_id: brief-2026-12-31-vite-plus-shell-completion-rce-ghsa-h9gv-f842-2hfx
revision: 1
activity_at: "2026-12-31T18:38:27Z"
title: Vite+ shell completion arbitrary code execution (CVE-2026-162169)
slug: 2026-12-vite-plus-shell-completion-rce-ghsa-h9gv-f842-2hfx
description: Vite+ versions 0.1.15 through 1.11.0 execute arbitrary JavaScript during shell completion on untrusted repositories.
date: "2026-12-31T18:38:27Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:voidzero-dev:vite-plus:*:*:*:*:*:*:*:*
has_poc: true
tags:
  - cve-2026-162169
  - rce
  - supply-chain
vendors:
  - voidzero-dev
products:
  - vite-plus
cves:
  - id: CVE-2026-162169
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-h9gv-f842-2hfx
  - https://cveawg.mitre.org/api/cve/CVE-2026-162169
---

## Overview
Vite+ is a unified toolchain and entry point for web development. From version 0.1.15 until 1.11.1, the CLI's dynamic completion feature for 'vp run' and 'vpr' commands launched the project-local vite-plus CLI to retrieve task names. An attacker-controlled repository containing a specific 'node_modules/vite-plus/package.json' and 'node_modules/vite-plus/dist/bin.js' could cause arbitrary JavaScript to execute with the developer's permissions when shell completion was triggered via the Tab key.

## Attack Chain
1. A developer clones an attacker-controlled repository.
2. The developer types 'vp run' or 'vpr' and presses the Tab key for command completion.
3. The vite-plus CLI resolves and executes the project-local 'dist/bin.js' file via the internal JavaScript executor before the user confirms the command or installs dependencies.

## Impact
Successful exploitation allows an attacker to execute arbitrary JavaScript with the OS permissions of the user performing the shell completion, potentially resulting in unauthorized data modification or access.

## Recommendation
This issue is fixed in version 1.11.1. Users are advised to upgrade to 1.11.1 or later.
