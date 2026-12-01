---
brief_id: brief-2026-12-01-tastyigniter-timing-channel-ghsa-46f8-hgf3-9p6m
event_id: brief-2026-12-01-tastyigniter-timing-channel-ghsa-46f8-hgf3-9p6m
revision: 1
activity_at: "2026-12-01T09:43:44Z"
title: 'TastyIgniter: ti-ext-user password reset timing side-channel (CVE-2026-134023)'
slug: 2026-12-tastyigniter-timing-channel-ghsa-46f8-hgf3-9p6m
description: The ti-ext-user extension for TastyIgniter contains a timing side-channel vulnerability in its password reset code comparison logic that is mitigated by existing endpoint rate limiting.
date: "2026-12-01T09:43:44Z"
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
  likelihood: unlikely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:tastyigniter:ti_ext_user:*:*:*:*:*:*:*:*
vendors:
  - TastyIgniter
products:
  - ti-ext-user
product_versions:
  - product: ti-ext-user
    range: < 4.2.0
cves:
  - id: CVE-2026-134023
    cvss: 7.4
    epss: 0.00767
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-46f8-hgf3-9p6m
  - https://cveawg.mitre.org/api/cve/CVE-2026-134023
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Upgrade ti-ext-user to version 4.2.0 or later
      evidence: This issue is fixed in version 4.2.0.
  gaps:
    - No automated detection rule is provided because the vulnerability is a code-level logic flaw and cannot be reliably detected through network traffic without high-volume, potentially disruptive timing analysis that would be blocked by existing rate limits.
---

## Overview
The TastyIgniter ti-ext-user extension prior to version 4.2.0 contains a security-sensitive comparison vulnerability. The `checkResetPasswordCode()` method in `src/Auth/Models/User.php` uses the PHP `!=` operator to compare a user-submitted reset code against the stored token. Because `!=` performs string comparison that returns upon finding the first differing byte, it creates a potential timing side-channel. 

## Impact
The timing side-channel theoretically allows an attacker to recover a 42-character reset token through analysis of response times. However, the vendor and associated advisory note that the login and reset endpoints are protected by a strict rate limit of six requests per minute per IP, rendering a practical attack against a 42-character high-entropy token infeasible in a real-world scenario. This issue is considered a defense-in-depth code quality gap rather than an active exploit.

## Recommendation
- Upgrade the TastyIgniter ti-ext-user extension to version 4.2.0 or later to implement a constant-time comparison using `hash_equals()`.
- Ensure that rate limiting on the login and password reset controllers remains enabled and is not relaxed for any client IP ranges.
