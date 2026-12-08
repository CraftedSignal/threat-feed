---
brief_id: brief-2026-12-08-morgan-path-traversal-ghsa-c57w-9q2x-54pc
event_id: brief-2026-12-08-morgan-path-traversal-ghsa-c57w-9q2x-54pc
revision: 1
activity_at: "2026-12-08T03:47:04Z"
title: 'Morgan: Path traversal via attacker-controlled filenames and URLs'
slug: 2026-12-morgan-path-traversal-ghsa-c57w-9q2x-54pc
description: Morgan's mirror command improperly validates package index responses, enabling path traversal, arbitrary file writes, and local file disclosure when processing malicious or tampered index data.
date: "2026-12-08T03:47:04Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:pip:morgan:*:*:*:*:*:*:*:*
vendors:
  - pip
products:
  - morgan
product_versions:
  - product: morgan
    range: <= 0.14.4
cves:
  - id: CVE-2026-77284
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-c57w-9q2x-54pc
---

## Overview
Morgan's `mirror` command trusts `filename` and `url` fields from package indexes without validation. An attacker controlling or tampering with an index can supply crafted filenames containing path separators or `..`, or non-HTTP download URLs.

## Attack Chain
Exploitation requires control of, or the ability to tamper with, the package index that the victim mirrors from. When the `mirror` command is executed, it builds a destination path by joining the index path, the package name, and the index-supplied filename. If the filename contains traversal sequences, the resulting write occurs outside the intended directory.

## Impact
This vulnerability allows writing content to arbitrary locations on the host system, such as user shell profiles, cron directories, or Python `site-packages`, which may escalate to arbitrary code execution with the privileges of the user running the mirror. Additionally, the use of `file://` URLs in the index can lead to the disclosure of local files.

## Recommendation
Users should upgrade to Morgan 0.15.0 or later. This release rejects invalid filenames, performs containment checks on target paths, and restricts download URLs to `http` and `https` schemes. For users unable to upgrade, the recommendation is to mirror only from trusted indexes accessed over HTTPS and to audit the index directory for unexpected files written outside of package subdirectories.
