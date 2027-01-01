---
brief_id: brief-2027-01-01-json-pp-vulnerabilities
event_id: brief-2027-01-01-json-pp-vulnerabilities
revision: 1
activity_at: "2027-01-01T00:22:42Z"
title: 'JSON::PP: Multiple vulnerabilities in Perl core module'
slug: 2027-01-json-pp-vulnerabilities
description: Multiple vulnerabilities in the Perl JSON::PP module allow for memory exhaustion, quadratic CPU usage, and JSON injection when processing untrusted JSON input.
date: "2027-01-01T00:22:42Z"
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
vendors:
  - Perl
products:
  - JSON-PP
  - perl
cves:
  - id: CVE-2026-118860
    kev_status: "false"
  - id: CVE-2026-118861
    kev_status: "false"
  - id: CVE-2026-118862
    kev_status: "false"
  - id: CVE-2026-118863
    kev_status: "false"
  - id: CVE-2026-118864
    kev_status: "false"
  - id: CVE-2026-160812
    kev_status: "false"
  - id: CVE-2026-160813
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1417
  - https://metacpan.org/release/ISHIGAKI/JSON-PP-4.19/changes
---

## Overview
Seven vulnerabilities have been identified in the Perl core module JSON::PP affecting versions prior to 4.19. These flaws enable resource exhaustion, data manipulation, and injection attacks.

### Vulnerability Details

- **CVE-2026-118860**: Input chunking can change the decoded value of top-level numbers in `incr_parse` (Affected: JSON::PP 3.99_01 to < 4.19; Perl 5.29.8 to < 5.45.6).
- **CVE-2026-118861**: Memory exhaustion by encoding exponent notation as full decimal digits under `allow_bignum`. Untrusted JSON decoded with `allow_bignum` and encoded again can exhaust memory (Affected: JSON::PP < 4.19; Perl 5.13.9 to < 5.45.6).
- **CVE-2026-118862**: Memory exhaustion via nested tagged values under `allow_tags` in `decode` (Affected: JSON::PP 3.99_01 to < 4.19; Perl 5.29.8 to < 5.45.6).
- **CVE-2026-118863**: Quadratic CPU usage on non-ASCII text in `decode` and `incr_parse` (Affected: JSON::PP 4.07 to < 4.19; Perl 5.35.7 to < 5.45.6).
- **CVE-2026-118864**: Memory exhaustion by buffering input past `max_size` after a NUL byte in `incr_parse` (Affected: JSON::PP 2.91_01 to < 4.19; Perl 5.27.1 to < 5.45.6).
- **CVE-2026-160812**: `decode` drops the digit 0 written as `\u0030` from strings and object keys (Affected: JSON::PP 4.08 to < 4.19; Perl 5.37.2 to < 5.45.6).
- **CVE-2026-160813**: JSON injection via unencoded `FREEZE` return values under `allow_tags` in `encode` (Affected: JSON::PP 3.99_01 to < 4.19; Perl 5.29.8 to < 5.45.6).

## Impact
Successful exploitation can result in denial-of-service through memory exhaustion or CPU consumption. Additionally, the injection vulnerability (CVE-2026-160813) allows attackers who control a string returned by `FREEZE` to add or overwrite keys in the encoded JSON. If the output is decoded with `allow_tags`, the attacker can also have `THAW` called with chosen arguments on any loaded class that defines it.

## Recommendation
- Upgrade to JSON::PP 4.19 or later.
- If the core module cannot be updated, install JSON::PP 4.19 or later into the `@INC` include path, so it takes precedence over the vulnerable core module shipped with Perl.
