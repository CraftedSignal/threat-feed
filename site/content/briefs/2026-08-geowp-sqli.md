---
brief_id: brief-2026-08-geowp-sqli
event_id: brief-2026-08-geowp-sqli
revision: 2
activity_at: "2027-01-02T07:59:25Z"
revision_history:
  - revision: 2
    at: "2027-01-02T07:59:25Z"
    checksum: sha256:18c46e5fffe36bb4b5096525b6b879bd15f76f916d9b7dc99b6033e55fb882a1
    summary: severity → critical; poc_available
    changed_fields:
      - action_plan
      - affected_products
      - affected_vendors
      - content
      - cpes
      - cves
      - exploitation_evidence
      - has_poc
      - lastmod
      - poc_references
      - priority_signals
      - qa_status
      - references
      - rules
      - severity
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=7AEE6872-7117-53AC-B299-BEBE08CBEBAA&utm_source=rss&utm_medium=rss
title: 'GEO My WordPress: Unauthenticated SQL Injection (CVE-2026-52715)'
slug: 2026-08-geowp-sqli
description: A public exploit has been published on Sploitus for CVE-2026-52715, an unauthenticated SQL injection vulnerability affecting GEO my WordPress versions 4.5.5 and earlier.
date: "2026-08-14T21:22:19Z"
lastmod: "2027-01-02T07:57:55Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Checked against CVE program entry and Sploitus advisory.
cpes:
  - cpe:2.3:a:eyalfitoussi:geo_my_wordpress:*:*:*:*:*:wordpress:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=7AEE6872-7117-53AC-B299-BEBE08CBEBAA&utm_source=rss&utm_medium=rss
tags:
  - wordpress
  - sql-injection
  - vulnerability
  - exploit-available
vendors:
  - Eyal Fitoussi
  - GEO my WP
products:
  - GEO my WordPress
product_versions:
  - product: GEO my WordPress
    range: < 4.5.5.1
  - product: GEO my WordPress
    range: <= 4.5.5
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Unauthenticated SQL injection in GEO my WP via parse_str of unsanitized query params into BETWEEN clause.
    confidence_band: high
cves:
  - id: CVE-2026-52715
    cvss: 9.3
    epss: 0.00243
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-52715
  - https://patchstack.com/database/wordpress/plugin/geo-my-wp/vulnerability/wordpress-geo-my-wordpress-plugin-4-5-5-sql-injection-vulnerability
  - https://sploitus.com/exploit?id=7AEE6872-7117-53AC-B299-BEBE08CBEBAA&utm_source=rss&utm_medium=rss
  - https://cveawg.mitre.org/api/cve/CVE-2026-52715
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
    - Application Security
  immediate_actions:
    - action: Upgrade GEO my WordPress to version 4.5.5.1 or later
      owner: IT Operations
      due: 24h
      evidence: Update the WordPress GEO my WordPress Plugin to the latest available version (at least 4.5.5.1).
  enrichment_needed:
    - item: CVE-2026-52715 exploit artifact from Sploitus
      owner: CTI
      reason: Assess specific request parameters utilized by the public exploit for detection engineering.
      evidence: A public exploit or PoC has been published on Sploitus for CVE-2026-52715.
  hunt_leads:
    - lead: Hunt for HTTP requests containing SQL injection payloads targeting GEO my WordPress plugin endpoints.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - WAF logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Unauthenticated SQL Injection in GEO my WordPress <= 4.5.5 versions.
  mitigation_plan:
    - priority: immediate
      action: Upgrade GEO my WordPress to version 4.5.5.1 or later
      owner: IT Operations
      addresses: CVE-2026-52715
      evidence: Update the WordPress GEO my WordPress Plugin to the latest available version (at least 4.5.5.1).
  gaps:
    - Complete visibility into third-party WordPress plugin versions across all enterprise web assets.
updates:
  - at: "2027-01-02T07:57:55Z"
    level: L3
    summary: severity → critical; poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=7AEE6872-7117-53AC-B299-BEBE08CBEBAA&utm_source=rss&utm_medium=rss
---

## Overview

A public exploit or proof of concept has been published on Sploitus for CVE-2026-52715, impacting the GEO my WordPress plugin. The vulnerability is an unauthenticated SQL injection issue present in plugin versions 4.5.5 and earlier, carrying a CVSS base score of 9.3 (Critical). The availability of public exploit code elevates the risk of exploitation for unpatched instances.

## Recommendation

- Upgrade GEO my WordPress to version 4.5.5.1 or later immediately to remediate CVE-2026-52715.
- Inventory all WordPress instances running the GEO my WordPress plugin to identify vulnerable versions (<= 4.5.5).
- Monitor web server access logs for anomalous database query parameters or SQL injection patterns targeting plugin endpoints.
