---
brief_id: brief-2026-12-03-fickling-ml-allowlist-analysis-ghsa-cffv-grgg-g429
event_id: brief-2026-12-03-fickling-ml-allowlist-analysis-ghsa-cffv-grgg-g429
revision: 1
activity_at: "2026-12-03T05:18:17Z"
title: Trail of Bits fickling MLAllowlist analysis bypass (CVE-2026-14535)
slug: 2026-12-fickling-ml-allowlist-analysis-ghsa-cffv-grgg-g429
description: A state management flaw in fickling allows pickled payloads to bypass MLAllowlist safety checks when run after the UnsafeImportsML analysis pass.
date: "2026-12-03T05:18:17Z"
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
  - cpe:2.3:a:trailofbits:fickling:*:*:*:*:*:python:*:*
vendors:
  - Trail of Bits
products:
  - fickling
product_versions:
  - product: fickling
    range: '>= 0.1.4, < 0.1.12'
cves:
  - id: CVE-2026-14535
    cvss: 8.8
    epss: 0.00332
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-cffv-grgg-g429
  - https://github.com/trailofbits/fickling/commit/41ce7cb01edd97072994039574a2301ebb3f463d
  - https://cveawg.mitre.org/api/cve/CVE-2026-14535
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Upgrade fickling to version 0.1.12 or later.
      owner: Application Engineering
      evidence: The vendor fix is confirmed in commit 41ce7cb01edd97072994039574a2301ebb3f463d.
  gaps:
    - No direct telemetry exists to detect the exploitation of this logic flaw; rely on software composition analysis to identify and remediate vulnerable versions.
---

## Overview

Trail of Bits fickling versions 0.1.4 through 0.1.11 contain a vulnerability (CVE-2026-14535) where the AnalysisContext object shares mutable state across independent analysis passes. Specifically, the UnsafeImportsML analyzer unconditionally registers shortened code representations in a shared set, which causes the subsequent MLAllowlist analyzer to falsely identify imports as already reported. This leads the MLAllowlist analyzer to skip its evaluation, effectively rendering it dead code in common analysis pipelines. As a result, standard library modules that are not explicitly denylisted may be evaluated as LIKELY_SAFE by check_safety(), allowing potentially malicious pickled payloads to be deserialized and executed by the fickling.load() API.

## Impact

If an application uses fickling with the default analysis pipeline, an attacker can craft a pickled payload using standard library modules to bypass security gates. The vulnerability leads to an incorrect safety verdict of LIKELY_SAFE, permitting the deserialization of untrusted input that would otherwise be blocked.

## Recommendation

- Update fickling to version 0.1.12 or later to resolve the shared state management issue.
- For applications that require an import allowlist, update calls to check_safety() to explicitly instantiate and pass the MLAllowlist analyzer in the analyzer parameter, ensuring it is configured for the specific analysis context.
