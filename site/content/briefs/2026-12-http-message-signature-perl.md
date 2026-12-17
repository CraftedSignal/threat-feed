---
brief_id: brief-2026-12-17-http-message-signature-perl
event_id: brief-2026-12-17-http-message-signature-perl
revision: 1
activity_at: "2026-12-17T01:47:16Z"
title: 'HTTP::Message::Signature: Multiple vulnerabilities (CVE-2026-154239, CVE-2026-154240, CVE-2026-154241)'
slug: 2026-12-http-message-signature-perl
description: Three vulnerabilities in the Perl HTTP::Message::Signature module allow signature verification bypass, expiry validation bypass, and log injection via unescaped header components.
date: "2026-12-17T01:47:16Z"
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
  validation_status: Content verified against oss-security advisory and CVE program records.
products:
  - HTTP::Message::Signature
product_versions:
  - product: HTTP::Message::Signature
    range: < 0.2.4
cves:
  - id: CVE-2026-154239
    kev_status: "false"
  - id: CVE-2026-154240
    kev_status: "false"
  - id: CVE-2026-154241
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1223
  - https://cveawg.mitre.org/api/cve/CVE-2026-154239
  - https://cveawg.mitre.org/api/cve/CVE-2026-154240
  - https://cveawg.mitre.org/api/cve/CVE-2026-154241
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Application Security
  immediate_actions:
    - action: Update all instances of HTTP::Message::Signature to version 0.2.4 or later.
      owner: IT Operations
      due: 48h
      evidence: Source identifies v0.2.4 as the fixed version for all three CVEs.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to 0.2.4 or later.
      owner: IT Operations
      addresses: CVE-2026-154239, CVE-2026-154240, CVE-2026-154241
      evidence: Official solution provided by the CVE program.
---

## Overview

Three vulnerabilities have been identified in the HTTP::Message::Signature Perl module, which implements RFC 9421. These flaws allow for the manipulation of signature verification labels, log injection, and signature replay attacks.

- CVE-2026-154239: A logic flaw where requests sharing an options hash can have their signature verification label set by an unauthenticated client, potentially causing valid requests to be rejected.
- CVE-2026-154240: An issue where unescaped component names from the Signature-Input header are included in error messages, leading to potential log injection.
- CVE-2026-154241: An expiry validation bypass where a client can prepend a signature member without an 'expires' parameter to cause the library to incorrectly validate expired signatures, facilitating replay attacks.

## Recommendation

- Upgrade the HTTP::Message::Signature module to version 0.2.4 or later immediately.
- If an immediate upgrade is not feasible, audit applications using this module to ensure that options hashes are not shared across different request contexts.
