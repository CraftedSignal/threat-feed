---
brief_id: brief-2026-12-03-fickling-safety-bypass-ghsa-m6fh-58r7-x697
event_id: brief-2026-12-03-fickling-safety-bypass-ghsa-m6fh-58r7-x697
revision: 1
activity_at: "2026-12-03T05:17:26Z"
title: Trail of Bits Fickling dangerous library import bypasses (CVE-2026-14534, CVE-2026-22607)
slug: 2026-12-fickling-safety-bypass-ghsa-m6fh-58r7-x697
description: Fickling fails to block specific standard library modules, allowing malicious pickle payloads to be incorrectly classified as safe and leading to potential arbitrary code execution.
date: "2026-12-03T05:17:26Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:trailofbits:fickling:*:*:*:*:*:*:*:*
  - cpe:2.3:a:trailofbits:fickling:*:*:*:*:*:python:*:*
vendors:
  - Trail of Bits
products:
  - fickling
cves:
  - id: CVE-2026-14534
    cvss: 8.8
    epss: 0.00366
    kev_status: "false"
  - id: CVE-2026-22607
    cvss: 7.8
    epss: 0.00522
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-m6fh-58r7-x697
  - https://cveawg.mitre.org/api/cve/CVE-2026-14534
  - https://cveawg.mitre.org/api/cve/CVE-2026-22607
---

## Overview
Fickling, a Python pickling decompiler and static analyzer, fails to identify specific standard library modules as unsafe. CVE-2026-22607 identifies that versions 0.1.6 and earlier do not treat 'cProfile' as unsafe, allowing malicious pickles using 'cProfile.run()' to be classified as 'SUSPICIOUS' instead of 'OVERTLY_MALICIOUS'. CVE-2026-14534 identifies that versions prior to 0.1.11 do not block '_posixsubprocess', 'site', and 'atexit', allowing malicious pickle payloads leveraging these modules to be misclassified as 'LIKELY_SAFE'. 

## Impact
If Fickling is used as a security gate to evaluate untrusted pickle files, an attacker can bypass security checks and achieve arbitrary code execution. The impact includes potential full system compromise depending on the privileges of the deserialization process.

## Recommendation
- Upgrade Fickling to version 0.1.7 or later to address the vulnerability documented in CVE-2026-22607.
- Upgrade Fickling to version 0.1.11 or later to address the vulnerabilities documented in CVE-2026-14534.
- Audit all workflows utilizing Fickling as a security filter to ensure they are updated.
