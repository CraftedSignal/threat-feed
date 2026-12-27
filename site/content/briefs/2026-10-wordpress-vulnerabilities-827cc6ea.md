---
brief_id: brief-2026-10-29-wordpress-vulnerabilities-827cc6ea
event_id: brief-2026-10-29-wordpress-vulnerabilities-827cc6ea
revision: 8
activity_at: "2026-11-19T16:15:02Z"
revision_history:
  - revision: 2
    at: "2026-10-30T12:41:05Z"
    checksum: sha256:110c05f5930be1ec5d7853dcbccfdaa03a6e039c3c6d59c639ab884d75ff6ec1
    summary: exploited:true
    changed_fields:
      - claim_state
      - exploitation_evidence
      - lastmod
      - references
      - updates
    source_urls:
      - https://www.securityweek.com/fresh-wordpress-vulnerability-in-attackers-crosshairs/
  - revision: 3
    at: "2026-10-30T18:02:22Z"
    checksum: sha256:8db31f872a4b42f01f1020e3b233967f47979c9b73cdebf46860848700b941a1
    summary: new product
    changed_fields:
      - affected_products
      - lastmod
      - references
      - updates
    source_urls:
      - https://pwn.watch/i/wordpress-7-1-4-security-release-oct-2026
  - revision: 4
    at: "2026-10-31T11:58:31Z"
    checksum: sha256:7b8d146a3f351775dc2fb13e58415efe079205e2d992929ad0e87d21ee0fefed
    summary: added coverage for WordPress Core (4.7-7.1.3)
    changed_fields:
      - action_plan
      - affected_products
      - cpes
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - tags
      - ttps
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-119977
  - revision: 5
    at: "2026-11-03T21:17:07Z"
    checksum: sha256:16a391bf2bbc7c570371ec01132ca098f029efa31d70e5ca3cdd6b415b37470f
    summary: new product
    changed_fields:
      - action_plan
      - affected_products
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://www.cve.org/CVERecord?id=CVE-2026-119977
  - revision: 6
    at: "2026-11-04T04:53:53Z"
    checksum: sha256:30adf846c928f92fe9a21ce34aa3654214beced94374ff5aa96f82a531056fe8
    summary: poc_available
    changed_fields:
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=A72A8D78-62B6-5036-AC22-7E5CF4E7551F&utm_source=rss&utm_medium=rss
  - revision: 7
    at: "2026-11-19T16:15:02Z"
    checksum: sha256:f336b095e47cd95d0c6bd7da7101e21e6c4719cc4b44b33662120da9b1958e68
    summary: KEV CVE-2026-119977
    changed_fields:
      - claim_state
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 8
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:ac6260e5b12056033a2511c940756b96515ab31d7dcd4311444d1f3808422fb3
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'WordPress: Multiple vulnerabilities in versions prior to 7.1.4'
slug: 2026-10-wordpress-vulnerabilities-827cc6ea
description: Multiple vulnerabilities in WordPress versions prior to 7.1.4 allow remote attackers to execute arbitrary code, conduct denial-of-service, perform unauthorized data access, and bypass security policies.
date: "2026-10-29T18:36:52Z"
lastmod: "2026-11-19T16:14:17Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.securityweek.com/fresh-wordpress-vulnerability-in-attackers-crosshairs/
  observed_at: "2026-10-30T12:04:13Z"
  confidence: medium
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Needs environment validation
cpes:
  - cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=A72A8D78-62B6-5036-AC22-7E5CF4E7551F&utm_source=rss&utm_medium=rss
tags:
  - wordpress
  - vulnerability
  - webserver
  - informational
  - remote-code-execution
vendors:
  - WordPress
products:
  - WordPress
  - WordPress core
product_versions:
  - product: WordPress
    range: < 7.1.4
  - product: WordPress Core
    range: 4.7-7.1.3
  - product: WordPress core
    range: < 7.1.4
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: This makes it possible for unauthenticated attackers to execute code on the server during the upgrade window.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: WordPress Core is vulnerable to Remote Code Execution in versions 4.7 through 7.1.3.
    confidence_band: high
cves:
  - id: CVE-2026-119977
    cvss: 8.1
    epss: 0.58236
    kev: true
    kev_status: "true"
references:
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1420/
  - https://wordpress.org/news/2026/10/wordpress-7-1-4/
  - https://www.securityweek.com/fresh-wordpress-vulnerability-in-attackers-crosshairs/
  - https://pwn.watch/i/wordpress-7-1-4-security-release-oct-2026
  - https://www.wordfence.com/blog/2026/10/wordpress-7-1-4-security-release-rce/
  - https://wordpress.org/documentation/wordpress-version/version-7-1-4/
  - https://nvd.nist.gov/vuln/detail/CVE-2026-119977
  - https://www.cve.org/CVERecord?id=CVE-2026-119977
  - https://www.cisa.gov/news-events/alerts/2026/11/03/cisa-adds-one-known-exploited-vulnerability-catalog
  - https://sploitus.com/exploit?id=A72A8D78-62B6-5036-AC22-7E5CF4E7551F&utm_source=rss&utm_medium=rss
  - https://www.wordfence.com/blog/2026/11/attackers-actively-probing-for-upgrade-window-rce-vulnerability-in-wordpress-core/
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Identify and upgrade WordPress instances to 7.1.4 or later.
      owner: IT Operations
      due: 48h
      evidence: Source recommends referencing vendor bulletin for patches.
    - action: Identify WordPress versions 4.7-7.1.3 across the environment
      owner: IT Operations
      due: 24h
      evidence: WordPress Core versions 4.7 through 7.1.3 are vulnerable
  hunt_leads:
    - lead: Monitor web server access logs for anomalous requests to directories associated with WordPress upgrade paths during scheduled maintenance windows
      technique_id: T1190
      data_needed:
        - Web server access logs (cs-uri-stem, sc-status, cs-method)
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The flaw arises from predictable, web-accessible staging paths utilized during full-package core upgrades.
  mitigation_plan:
    - priority: immediate
      action: Upgrade WordPress core to 7.1.4.
      owner: IT Operations
      addresses: WordPress versions < 7.1.4
      evidence: Official security bulletin (wordpress-7-1-4).
    - priority: immediate
      action: Upgrade WordPress to 7.1.4 or later
      owner: IT Operations
      addresses: CVE-2026-119977
      evidence: WordPress Core is vulnerable to Remote Code Execution in versions 4.7 through 7.1.3.
updates:
  - at: "2026-10-30T18:01:47Z"
    level: L1
    summary: new product
    sources:
      - pwn-watch
    source_urls:
      - https://pwn.watch/i/wordpress-7-1-4-security-release-oct-2026
  - at: "2026-10-31T11:57:08Z"
    level: L2
    summary: added coverage for WordPress Core (4.7-7.1.3)
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-119977
  - at: "2026-11-03T21:16:24Z"
    level: L1
    summary: new product
    sources:
      - cisa-kev
    source_urls:
      - https://www.cve.org/CVERecord?id=CVE-2026-119977
  - at: "2026-11-04T04:53:12Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=A72A8D78-62B6-5036-AC22-7E5CF4E7551F&utm_source=rss&utm_medium=rss
  - at: "2026-11-19T16:14:17Z"
    level: L3
    summary: KEV CVE-2026-119977
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

The French National Cybersecurity Agency (ANSSI) has published an advisory regarding multiple vulnerabilities identified in WordPress versions prior to 7.1.4. According to the vendor security bulletin, these flaws enable remote attackers to perform arbitrary code execution, denial-of-service, information disclosure, security policy bypass, and cross-site scripting (XSS) attacks. Users must refer to the vendor documentation for specific mitigation steps and apply the necessary updates.

## Impact

Successful exploitation may result in full system compromise via arbitrary code execution, service disruption, or unauthorized access to sensitive application data.

## Recommendation

- Inventory all WordPress deployments across the organization to identify instances running versions older than 7.1.4.
- Upgrade all vulnerable WordPress installations to version 7.1.4 or later immediately.
- Review the official WordPress security bulletin for any specific post-patch configuration requirements.
