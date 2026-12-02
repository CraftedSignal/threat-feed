---
brief_id: brief-2026-12-02-node-tar-linkpath-injection-ghsa-ffhw-4r4q-5cwv
event_id: brief-2026-12-02-node-tar-linkpath-injection-ghsa-ffhw-4r4q-5cwv
revision: 1
activity_at: "2026-12-02T05:28:14Z"
title: 'node-tar: Global PAX extended header linkpath injection (CVE-2026-140239)'
slug: 2026-12-node-tar-linkpath-injection-ghsa-ffhw-4r4q-5cwv
description: The node-tar library fails to filter 'linkpath' fields from Global PAX extended headers in the tar.Parser API, enabling arbitrary file read or write in downstream applications that trust the unvalidated 'entry.linkpath' property.
date: "2026-12-02T05:28:14Z"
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
  validation_status: test_defined
cpes:
  - cpe:2.3:a:isaacs:tar:*:*:*:*:*:*:*:*
has_poc: true
tags:
  - CVE-2026-140239
  - supply-chain
  - input-validation
vendors:
  - isaacs
products:
  - tar
product_versions:
  - product: tar
    range: < 8.0.0
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Any application or tool that uses tar.Parser or tar.list() directly and uses entry.linkpath to build filesystem paths can be made to read or write files outside the intended directory via a crafted symlink.
cves:
  - id: CVE-2026-140239
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-ffhw-4r4q-5cwv
  - https://cveawg.mitre.org/api/cve/CVE-2026-140239
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify Node.js applications that utilize the 'tar' library by auditing package.json dependencies and searching for 'require("tar")' or 'import ... from "tar"' statements. Once identified, perform static analysis on source code to find usage of 'tar.Parser' or 'tar.list()' where the resulting entry object's 'linkpath' property is used as a parameter for 'fs.symlinkSync', 'fs.writeFileSync', or path concatenation without prior validation that the path remains within the intended extraction directory.
      technique_id: T1190
      data_needed:
        - source_code_repositories
        - package_json_files
        - application_dependencies
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Any application or tool that uses tar.Parser or tar.list() directly and uses entry.linkpath to build filesystem paths can be made to read or write files outside the intended directory via a crafted symlink.
  mitigation_plan:
    - priority: immediate
      action: Upgrade node-tar to version 8.0.0 or later.
      evidence: This issue is fixed in version 8.0.0.
    - priority: short_term
      action: Review custom implementations using node-tar's Parser or list APIs for trusted use of entry.linkpath.
      evidence: Direct tar.Parser or tar.list consumers that trust this value can create paths or symlinks outside their intended directory.
  gaps:
    - No direct telemetry or Sigma rules available for detecting archive-based path injection attempts; audit dependency manifests to identify vulnerable library versions.
---

## Overview
node-tar (before 8.0.0) contains a vulnerability where a Global Extended Header (PAX type 'g') containing a 'linkpath' field is incorrectly processed by the `tar.Parser` API. Specifically, the `read-entry.js` component fails to filter the 'linkpath' field, allowing it to populate the `entry.linkpath` property for every entry in an archive without triggering a warning, even when `strict: true` is configured. While the library's high-level `tar.x()` and `tar.extract()` functions contain internal guards that prevent this traversal, downstream applications using the lower-level `tar.Parser` or `tar.list()` APIs are vulnerable if they utilize `entry.linkpath` for filesystem operations without independent validation.

## Impact
Successful exploitation allows an attacker to manipulate file paths or create symlinks outside of the intended directory. This can result in arbitrary file read or write access if the consuming application trusts the injected `linkpath` value. This affects archive inspection tools, CI/CD scanners, and custom extraction logic that relies directly on `tar.Parser` entry data.

## Recommendation
Upgrade `node-tar` to version 8.0.0 or later to ensure `linkpath` is correctly filtered from Global Extended Headers within the `read-entry.js` component. Applications using `tar.Parser` or `tar.list()` must independently validate that `entry.linkpath` or `entry.path` values stay within the expected working directory, regardless of the library's internal protection. Avoid relying on `strict: true` alone for security, as it failed to alert on this specific injection.
