---
brief_id: brief-2026-12-17-php-security-update
event_id: brief-2026-12-17-php-security-update
revision: 2
activity_at: "2026-12-17T20:28:14Z"
revision_history:
  - revision: 2
    at: "2026-12-17T20:28:14Z"
    checksum: sha256:03f846c74df3badba19a0c93ebe8c65de09b045bb9827e359e20699ecd1467ba
    summary: added CVE-2026-128988 +4
    changed_fields:
      - affected_products
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://www.securityweek.com/php-security-updates-resolve-critical-code-execution-vulnerabilities/
title: 'PHP: Multiple security vulnerabilities'
slug: 2026-12-php-security-update
description: The Canadian Centre for Cyber Security has issued an advisory regarding security vulnerabilities affecting multiple versions of the PHP programming language.
date: "2026-12-17T17:02:55Z"
lastmod: "2026-12-17T20:18:56Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Content validated against the provided CCCS source advisory.
cpes:
  - cpe:2.3:a:php:php:*:*:*:*:*:*:*:*
vendors:
  - PHP
products:
  - PHP
product_versions:
  - product: PHP
    range: 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1
  - product: PHP
    range: < 8.2.37
  - product: PHP
    range: < 8.3.38
  - product: PHP
    range: < 8.4.29
  - product: PHP
    range: < 8.5.14
  - product: PHP
    range: < 8.6.1
cve_verification:
  CVE-2026-128988:
    status: verified
    source: nvd
    checked_at: 2026-12-17T20:05:19.590191614Z
  CVE-2026-150630:
    status: verified
    source: nvd
    checked_at: 2026-12-17T20:05:20.107821505Z
  CVE-2026-150691:
    status: verified
    source: nvd
    checked_at: 2026-12-17T20:05:17.730112599Z
  CVE-2026-151070:
    status: verified
    source: nvd
    checked_at: 2026-12-17T20:05:18.703684581Z
  CVE-2026-151113:
    status: verified
    source: nvd
    checked_at: 2026-12-17T20:05:19.055265054Z
cves:
  - id: CVE-2026-151113
    kev_status: "false"
  - id: CVE-2026-150630
    kev_status: "false"
  - id: CVE-2026-151070
    kev_status: "false"
  - id: CVE-2026-128988
    kev_status: "false"
  - id: CVE-2026-150691
    kev_status: "false"
references:
  - https://cyber.gc.ca/en/alerts-advisories/php-security-advisory-av26-1278
  - https://github.com/php/php-src/security/advisories
  - https://www.php.net/
  - https://www.securityweek.com/php-security-updates-resolve-critical-code-execution-vulnerabilities/
action_plan:
  priority: elevated
  owners:
    - IT Operations
  immediate_actions:
    - action: Upgrade PHP instances to version 8.2.37, 8.3.38, 8.4.29, 8.5.14, or 8.6.1 based on current branch
      owner: IT Operations
      due: 48h
      evidence: Source advisory AV26-1278
  mitigation_plan:
    - priority: immediate
      action: Update PHP to latest secure release
      owner: IT Operations
      addresses: PHP security vulnerabilities in AV26-1278
      evidence: Source advisory AV26-1278
updates:
  - at: "2026-12-17T20:18:56Z"
    level: L2
    summary: added CVE-2026-128988 +4
    sources:
      - securityweek
    source_urls:
      - https://www.securityweek.com/php-security-updates-resolve-critical-code-execution-vulnerabilities/
---

## Overview

The Canadian Centre for Cyber Security (CCCS) released an advisory (AV26-1278) concerning security vulnerabilities in the PHP runtime. While the specific vulnerability details are not disclosed in the advisory, the PHP development team has released patches to address these issues. Users and administrators should update their PHP installations to the latest available releases to mitigate risks.

## Recommendation

- Update all PHP installations to the following versions or later to address the vulnerabilities: 8.2.37, 8.3.38, 8.4.29, 8.5.14, or 8.6.1.
- Monitor the official PHP Security Releases page for ongoing vulnerability disclosure and security patch details.
- Inventory all PHP environments within the infrastructure to ensure proper patching coverage.
