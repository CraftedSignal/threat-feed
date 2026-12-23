---
brief_id: brief-2026-12-23-wsgidav-path-traversal-ghsa-wm65-64rq-rh8r
event_id: brief-2026-12-23-wsgidav-path-traversal-ghsa-wm65-64rq-rh8r
revision: 1
activity_at: "2026-12-23T22:55:21Z"
title: 'WsgiDAV: Path traversal via intermediate symlinks (CVE-2026-55560)'
slug: 2026-12-wsgidav-path-traversal-ghsa-wm65-64rq-rh8r
description: WsgiDAV versions prior to 4.3.5 are vulnerable to a path traversal flaw in the FilesystemProvider that allows unauthorized file access by bypassing root-containment checks using symbolic links.
date: "2026-12-23T22:55:21Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:wsgidav:wsgidav:*:*:*:*:*:*:*:*
vendors:
  - WsgiDAV
products:
  - wsgidav
product_versions:
  - product: wsgidav
    range: < 4.3.5
cves:
  - id: CVE-2026-55560
    cvss: 7.4
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-wm65-64rq-rh8r
  - https://cveawg.mitre.org/api/cve/CVE-2026-55560
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Upgrade wsgidav to version 4.3.5 or later.
      addresses: CVE-2026-55560
  gaps:
    - No specific detection rules can be provided due to the lack of observable attacker behavioral logs in the advisory; detection should focus on auditing file access patterns outside expected WebDAV root directories.
---

## Overview
WsgiDAV, a WebDAV server based on WSGI, contains a vulnerability in its FilesystemProvider component (CVE-2026-55560). The flaw exists because the lexical root-containment check in wsgidav/fs_dav_provider.py incorrectly validates paths when follow_symlinks is false. Specifically, the implementation only validates the leaf path component, failing to account for intermediate symbolic links within the shared tree that point outside the intended root directory. An attacker can request a non-link descendant, causing both the leaf-only guard and the lexical containment check to pass, thereby enabling read, write, or deletion access to files outside the configured share.

## Impact
Successful exploitation allows an unauthenticated remote attacker to perform unauthorized file operations outside the restricted WebDAV root directory, according to their configured WebDAV permissions. This may result in unauthorized disclosure or modification of sensitive files on the underlying host system.

## Recommendation
Upgrade the WsgiDAV package to version 4.3.5 or later.
