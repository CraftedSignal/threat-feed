---
brief_id: brief-2026-12-17-php-security-update
event_id: brief-2026-12-17-php-security-update
revision: 7
activity_at: "2026-12-17T22:57:08Z"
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
  - revision: 3
    at: "2026-12-17T22:57:08Z"
    checksum: sha256:077c6412fa7bb575380467a4dd39a4aa94c41e5d13ac9a9883979f384571a840
    summary: new product
    changed_fields:
      - affected_products
      - cve_verification
      - lastmod
      - references
      - updates
    source_urls:
      - https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161
  - revision: 4
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:21d262b50b854cb96cbaf3cd9a1d3fddc259316e8506181ec7397cbd301f5ebc
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 5
    at: "2026-12-23T05:46:43Z"
    checksum: sha256:cc431555c2d34bff60b9520df63eef6a6802b06cf751bbca717b3f5b25c3f4b1
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 6
    at: "2026-12-23T22:43:35Z"
    checksum: sha256:a2708bdd11f84c7ba74780bea874f09e59762693729aa042bd06a7e71c8c4999
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 7
    at: "2026-12-26T03:18:41Z"
    checksum: sha256:59c816cc68080bc4f89397f37fcd94873565b86f74d31551e24c84ecad688700
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'PHP: Multiple security vulnerabilities'
slug: 2026-12-php-security-update
description: The Canadian Centre for Cyber Security has issued an advisory regarding security vulnerabilities affecting multiple versions of the PHP programming language.
date: "2026-12-17T17:02:55Z"
lastmod: "2026-12-17T22:51:39Z"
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
  - PHP (8.2 < 8.2.37, 8.3 < 8.3.38, 8.4 < 8.4.29, 8.5 < 8.5.14, 8.6 < 8.6.1)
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
    checked_at: 2026-12-17T22:51:38.086670583Z
  CVE-2026-150630:
    status: verified
    source: nvd
    checked_at: 2026-12-17T22:51:38.628982634Z
  CVE-2026-150691:
    status: verified
    source: nvd
    checked_at: 2026-12-17T22:51:38.87233829Z
  CVE-2026-151070:
    status: verified
    source: nvd
    checked_at: 2026-12-17T22:51:39.090417716Z
  CVE-2026-151113:
    status: verified
    source: nvd
    checked_at: 2026-12-17T22:51:39.302440093Z
cves:
  - id: CVE-2026-151113
    epss: 0.07437
    kev_status: "false"
  - id: CVE-2026-150630
    epss: 0.02493
    kev_status: "false"
  - id: CVE-2026-151070
    epss: 0.01488
    kev_status: "false"
  - id: CVE-2026-128988
    epss: 0.03726
    kev_status: "false"
  - id: CVE-2026-150691
    epss: 0.01738
    kev_status: "false"
references:
  - https://cyber.gc.ca/en/alerts-advisories/php-security-advisory-av26-1278
  - https://github.com/php/php-src/security/advisories
  - https://www.php.net/
  - https://www.securityweek.com/php-security-updates-resolve-critical-code-execution-vulnerabilities/
  - https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161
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
  - at: "2026-12-17T22:51:39Z"
    level: L1
    summary: new product
    sources:
      - ms-isac
    source_urls:
      - https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161
---

## Overview

The Canadian Centre for Cyber Security (CCCS) released an advisory (AV26-1278) concerning security vulnerabilities in the PHP runtime. While the specific vulnerability details are not disclosed in the advisory, the PHP development team has released patches to address these issues. Users and administrators should update their PHP installations to the latest available releases to mitigate risks.

## Recommendation

- Update all PHP installations to the following versions or later to address the vulnerabilities: 8.2.37, 8.3.38, 8.4.29, 8.5.14, or 8.6.1.
- Monitor the official PHP Security Releases page for ongoing vulnerability disclosure and security patch details.
- Inventory all PHP environments within the infrastructure to ensure proper patching coverage.
