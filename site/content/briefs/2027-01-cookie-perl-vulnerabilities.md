---
brief_id: brief-2027-01-02-cookie-perl-vulnerabilities
event_id: brief-2027-01-02-cookie-perl-vulnerabilities
revision: 1
activity_at: "2027-01-02T02:50:28Z"
title: 'Cookie for Perl: Multiple security flaws including prefix stripping and weak encryption (CVE-2026-149851, CVE-2026-149852, CVE-2026-149853)'
slug: 2027-01-cookie-perl-vulnerabilities
description: Cookie versions before 0.5.0 for Perl suffer from multiple security issues including stripping __Host- and __Secure- cookie prefixes, using excessively weak encryption keys and IVs, and lacking authentication for encrypted cookie values.
date: "2027-01-02T02:50:28Z"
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
  validation_status: Checked against CVE Program records and oss-security mailing list.
tags:
  - perl
  - cpan
  - cookie
  - cryptography
  - vulnerability
products:
  - Cookie
product_versions:
  - product: Cookie
    range: < 0.5.0
cves:
  - id: CVE-2026-149851
    cvss: 5.3
    epss: 0.00361
    kev_status: "false"
  - id: CVE-2026-149852
    cvss: 7.5
    epss: 0.00282
    kev_status: "false"
  - id: CVE-2026-149853
    cvss: 9.1
    epss: 0.00263
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1209
  - https://cveawg.mitre.org/api/cve/CVE-2026-149851
  - https://cveawg.mitre.org/api/cve/CVE-2026-149852
  - https://cveawg.mitre.org/api/cve/CVE-2026-149853
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Development
  immediate_actions:
    - action: Upgrade Cookie for Perl to v0.5.0 or later
      owner: Development
      due: 24h
      evidence: Upgrade to Cookie v0.5.0 or later.
  mitigation_plan:
    - priority: immediate
      action: Upgrade Cookie for Perl to v0.5.0 or later
      owner: IT Operations
      addresses: CVE-2026-149851, CVE-2026-149852, CVE-2026-149853
      evidence: Upgrade to Cookie v0.5.0 or later.
---

## Overview

Cookie for Perl versions before 0.5.0 contain multiple security vulnerabilities. CVE-2026-149851 involves stripping __Host- and __Secure- prefixes from cookie names, removing the protection they provide and allowing sibling subdomain overwrites. CVE-2026-149852 involves encrypting cookie values with a key and IV reduced to only 16 possible values each, allowing recovery in at most 256 trial decryptions. CVE-2026-149853 involves encrypting cookie values without authentication, allowing a client to alter decrypted values such as roles or user IDs.

## Impact

Attackers can bypass cookie prefix protections, decrypt cookie values through brute force of reduced keys and IVs, and tamper with encrypted cookie values without knowing the encryption key.

## Recommendation

Upgrade Cookie for Perl to version 0.5.0 or later immediately to resolve CVE-2026-149851, CVE-2026-149852, and CVE-2026-149853.
