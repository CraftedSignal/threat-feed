---
brief_id: brief-2026-07-wp2shell-rce-wordpress
event_id: brief-2026-07-wp2shell-rce-wordpress
revision: 4
activity_at: "2027-01-02T08:53:38Z"
revision_history:
  - revision: 2
    at: "2027-01-02T08:48:03Z"
    checksum: sha256:1fc7084ea0a4f4d89b43fab29792041f2a4085fd4ff589eeba299b2afc577c1c
    summary: exploited:true; poc_available; KEV CVE-2026-63030; wordpress core version 6.9.0 - 6.9.4, 7.0.0 - 7.0.1
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cpes
      - cves
      - exploitation_evidence
      - has_poc
      - lastmod
      - poc_references
      - priority_score
      - priority_signals
      - qa_status
      - references
      - source_assessment
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-GBRSH-CVE-2026-63030&utm_source=rss&utm_medium=rss
  - revision: 3
    at: "2027-01-02T08:53:38Z"
    checksum: sha256:c27650577800cd428bdc64c38e2c405eb87e5104d79f9abf224b3f720f08ce01
    summary: KEV CVE-2026-60137
    changed_fields:
      - cves
      - lastmod
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 4
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:c0a274b5cc8e005978d566c7278afd456b389d49c713ebc21853dd5a4efe4117
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'WordPress: SQL injection in WordPress Core (CVE-2026-63030)'
slug: 2026-07-wp2shell-rce-wordpress
description: A public proof-of-concept exploit has been published on Sploitus for CVE-2026-63030, a critical SQL injection vulnerability affecting WordPress Core versions 6.9.0 through 6.9.4 and 7.0.0 through 7.0.1.
date: "2026-07-17T22:47:35Z"
lastmod: "2027-01-02T08:52:49Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2027-01-02T08:27:38Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Checked against CVE record metadata and Sploitus advisory text.
cpes:
  - cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-GBRSH-CVE-2026-63030&utm_source=rss&utm_medium=rss
tags:
  - wordpress
  - rce
  - web-vulnerability
  - cve
  - vulnerability
  - sql-injection
  - exploit-published
vendors:
  - WordPress
products:
  - WordPress Core
  - WordPress Core (6.9.0 - 6.9.4, 7.0.0 - 7.0.1)
  - WordPress Core 6.9.0
  - WordPress Core 6.9.1
  - WordPress Core 6.9.2
  - WordPress Core 6.9.3
  - WordPress Core 6.9.4
  - WordPress Core 7.0.0
  - WordPress Core 7.0.1
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: The affected WordPress REST API is public-facing, and the vendor advisory describes an unauthenticated remote code execution chain.
    confidence_band: high
cves:
  - id: CVE-2026-63030
    cvss: 9.8
    epss: 0.97489
    kev: true
    kev_status: "true"
  - id: CVE-2026-60137
    cvss: 5.9
    epss: 0.89557
    kev: true
    kev_status: "true"
references:
  - https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-ff9f-jf42-662q
  - https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-fpp7-x2x2-2mjf
  - https://wordpress.org/news/2026/07/wordpress-7-0-2-release/
  - https://blog.cloudflare.com/wordpress-vulnerabilities/
  - https://slcyber.io/research-center/wp2shell-pre-authentication-rce-in-wordpress-core/
  - https://www.rapid7.com/blog/post/etr-cve-2026-63030-wp2shell-a-critical-remote-code-execution-vulnerability-in-wordpress-core
  - https://www.securityweek.com/wp2shell-wordpress-vulnerabilities-exploited-in-the-wild/
  - https://nvd.nist.gov/vuln/detail/CVE-2026-63030
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-GBRSH-CVE-2026-63030&utm_source=rss&utm_medium=rss
  - https://cveawg.mitre.org/api/cve/CVE-2026-63030
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Upgrade WordPress Core to version 6.9.5 or 7.0.2 to address CVE-2026-63030
      owner: IT Operations
      due: 24h
      evidence: Primary CVE metadata defines fixed releases 6.9.5 and 7.0.2 for the respective affected branches.
  hunt_leads:
    - lead: Hunt for anomalous or malformed HTTP requests and corresponding database query errors or unusual database activity targeting WordPress instances.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - Database query logs
        - Application error logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Public PoC exploit for SQL injection in WordPress Core versions 6.9.0-6.9.4 and 7.0.0-7.0.1 is available.
  mitigation_plan:
    - priority: immediate
      action: Upgrade WordPress Core to 6.9.5 or 7.0.2
      owner: IT Operations
      addresses: CVE-2026-63030
      evidence: Release-bound remediation derived from CVE Program affected bounds.
  gaps:
    - Detailed packet captures or precise request signatures for the published PoC are not provided.
updates:
  - at: "2027-01-02T08:47:23Z"
    level: L3
    summary: exploited:true; poc_available; KEV CVE-2026-63030; wordpress core version 6.9.0 - 6.9.4, 7.0.0 - 7.0.1
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-GBRSH-CVE-2026-63030&utm_source=rss&utm_medium=rss
  - at: "2027-01-02T08:52:49Z"
    level: L3
    summary: KEV CVE-2026-60137
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

A public proof-of-concept exploit has been published on Sploitus for CVE-2026-63030, an unauthenticated SQL injection vulnerability affecting WordPress Core. According to CVE Program metadata and primary advisory details, the vulnerability impacts WordPress Core versions 6.9.0 through 6.9.4 and versions 7.0.0 through 7.0.1. The CVSS 3.1 score is 9.8 (Critical) with a vector string of CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, indicating network attack vector with no privileges or user interaction required.

## Impact

Successful exploitation could allow an unauthenticated attacker to compromise confidentiality, integrity, and availability of the underlying database and application.

## Recommendation

- Upgrade WordPress Core to version 6.9.5 or later for deployments on the 6.9.x branch, or to version 7.0.2 or later for deployments on the 7.0.x branch.
- Monitor web server access logs and database query logs for anomalous SQL statements or exploitation attempts targeting vulnerable WordPress instances.
