---
brief_id: brief-2026-12-28-vim-security-advisories
event_id: brief-2026-12-28-vim-security-advisories
revision: 1
activity_at: "2026-12-28T01:47:12Z"
title: 'Vim: Code injection via filetype plugins (CVE-2026-160589, CVE-2026-160590)'
slug: 2026-12-vim-security-advisories
description: Vim filetype plugins for Cucumber and Ruby allow local code execution when processing files from directories containing backtick characters.
date: "2026-12-28T01:47:12Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: D
  credibility: "3"
  rating: D3
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:vim:vim:*:*:*:*:*:*:*:*
vendors:
  - Vim
products:
  - Vim
affected_os:
  - Unix
cves:
  - id: CVE-2026-160589
    cvss: 5.7
    kev_status: "false"
  - id: CVE-2026-160590
    cvss: 5.7
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1354
  - https://github.com/vim/vim/security/advisories/GHSA-7xr8-23mp-36rv
  - https://cveawg.mitre.org/api/cve/CVE-2026-160589
  - https://cveawg.mitre.org/api/cve/CVE-2026-160590
---

## Overview

Vim has released patches addressing two code injection vulnerabilities in its filetype plugins on Unix platforms. Both vulnerabilities allow for local code execution when a user interacts with files in directories containing backtick characters.

- CVE-2026-160589: The Cucumber filetype plugin builds a glob pattern and a jump command from the directory of the feature file without escaping. This vulnerability is triggered when the user navigates to a step definition or uses omni completion. CVSS v4.0 metrics indicate this requires no privileges (PR:N) and active user interaction (UI:A).
- CVE-2026-160590: The Ruby filetype plugin searches for a ".ruby-version" file using an unescaped path. This vulnerability is triggered when the file is opened. CVSS v4.0 metrics indicate this requires no privileges (PR:N) and active user interaction (UI:A).

## Impact

These vulnerabilities allow local code execution in the context of the Vim editor. The attack is limited to Unix platforms and requires the user to perform specific actions, such as opening a file or navigating through a directory structure where the attacker has placed a backtick in the parent directory name.

## Recommendation

- Upgrade to Vim 9.2.1607 or later to address CVE-2026-160589.
- Upgrade to Vim 9.2.1606 or later to address CVE-2026-160590.
