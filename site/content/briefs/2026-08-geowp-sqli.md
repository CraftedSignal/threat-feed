---
brief_id: brief-2026-08-geowp-sqli
event_id: brief-2026-08-geowp-sqli
revision: 4
activity_at: "2027-01-02T09:44:07Z"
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
  - revision: 3
    at: "2027-01-02T09:44:07Z"
    checksum: sha256:59d40872219644594ea41599f25a12b8bad3232d10bd3c840e2bdd6ffa2aae87
    summary: 'added detection rule: Exploitation of CVE-2026-52715 GEO My WordPress SQL Injection'
    changed_fields:
      - action_plan
      - content
      - cpes
      - lastmod
      - poc_references
      - references
      - rules
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-686F6C61-POC-GEOLEAK-CVE-2026-52715&utm_source=rss&utm_medium=rss
  - revision: 4
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:e564b506291a58ff7a6b39dd4c403724da9bc0c2bc0c3f44da499f90f8d3376e
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'GEO my WordPress: Unauthenticated SQL injection in map boundary parameters (CVE-2026-52715)'
slug: 2026-08-geowp-sqli
description: CVE-2026-52715 is an unauthenticated SQL injection vulnerability in the GEO my WordPress plugin affecting versions 4.5.5 and earlier, allowing arbitrary database read access via unsanitized map boundary parameters.
date: "2026-08-14T21:22:19Z"
lastmod: "2027-01-02T09:43:13Z"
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
  - cpe:2.3:a:eyal_fitoussi:geo_my_wordpress:*:*:*:*:*:wordpress:*:*
  - cpe:2.3:a:eyalfitoussi:geo_my_wordpress:*:*:*:*:*:wordpress:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=7AEE6872-7117-53AC-B299-BEBE08CBEBAA&utm_source=rss&utm_medium=rss
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-686F6C61-POC-GEOLEAK-CVE-2026-52715&utm_source=rss&utm_medium=rss
tags:
  - wordpress
  - sql-injection
  - vulnerability
  - exploit-available
  - plugin
  - cve
  - unauthenticated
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
    epss: 0.0134
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-52715
  - https://patchstack.com/database/wordpress/plugin/geo-my-wp/vulnerability/wordpress-geo-my-wordpress-plugin-4-5-5-sql-injection-vulnerability
  - https://sploitus.com/exploit?id=7AEE6872-7117-53AC-B299-BEBE08CBEBAA&utm_source=rss&utm_medium=rss
  - https://cveawg.mitre.org/api/cve/CVE-2026-52715
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-686F6C61-POC-GEOLEAK-CVE-2026-52715&utm_source=rss&utm_medium=rss
rules:
  - title: Exploitation of CVE-2026-52715 GEO My WordPress SQL Injection
    description: Detects exploitation of CVE-2026-52715, an unauthenticated SQL injection vulnerability in the GEO my WordPress plugin, where malicious payloads such as time-based or boolean-based SQL injection functions are injected into the swlatlng or nelatlng map boundary parameters.
    platform: sigma
    severity: critical
    tactics:
      - initial_access
    techniques:
      - T1190
    data_sources:
      - webserver
rules_count: 1
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
    - Application Security
    - Detection Engineering
  immediate_actions:
    - action: Upgrade GEO my WordPress to version 4.5.5.1 or later
      owner: IT Operations
      due: 24h
      evidence: Update the WordPress GEO my WordPress Plugin to the latest available version (at least 4.5.5.1).
    - action: Upgrade GEO my WordPress plugin to version 4.5.5.1 or later across all vulnerable WordPress sites
      owner: IT Operations
      due: 24h
      evidence: CVE Program source record recommends updating to at least version 4.5.5.1.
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
    - lead: Hunt for incoming HTTP GET requests containing SQL injection patterns or function keywords such as SLEEP() targeted against WordPress pages executing the GEO my WordPress shortcode.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - HTTP query string parameters
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An unauthenticated SQL injection in the gmw_get_locations_within_boundaries_sql() function where map boundary parameters such as swlatlng and nelatlng are interpolated directly into the SQL WHERE clause.
  mitigation_plan:
    - priority: immediate
      action: Upgrade GEO my WordPress to version 4.5.5.1 or later
      owner: IT Operations
      addresses: CVE-2026-52715
      evidence: Update the WordPress GEO my WordPress Plugin to the latest available version (at least 4.5.5.1).
    - priority: immediate
      action: Upgrade GEO my WordPress to 4.5.5.1 or later
      owner: IT Operations
      addresses: CVE-2026-52715
      evidence: CVE Program source and official patch advisory.
  gaps:
    - Complete visibility into third-party WordPress plugin versions across all enterprise web assets.
    - Web application firewall rule effectiveness against blind SQL injection variants needs tuning.
updates:
  - at: "2027-01-02T07:57:55Z"
    level: L3
    summary: severity → critical; poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=7AEE6872-7117-53AC-B299-BEBE08CBEBAA&utm_source=rss&utm_medium=rss
  - at: "2027-01-02T09:43:13Z"
    level: L1
    summary: 'added detection rule: Exploitation of CVE-2026-52715 GEO My WordPress SQL Injection'
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-686F6C61-POC-GEOLEAK-CVE-2026-52715&utm_source=rss&utm_medium=rss
---

## Overview

CVE-2026-52715 is an unauthenticated SQL injection vulnerability in the `gmw_get_locations_within_boundaries_sql()` function of the GEO my WordPress plugin, affecting all versions 4.5.5 and earlier. The flaw allows unauthenticated attackers to inject arbitrary SQL through the `swlatlng` or `nelatlng` query string parameters without cookies, nonces, or authentication. The vulnerability was discovered by researcher alvarodh5 and patched in version 4.5.5.1.

## Attack Chain

1. The attacker sends an unauthenticated public GET request containing malicious payload strings within map boundary parameters to a WordPress page featuring the `[gmw]` shortcode.
2. The request reaches `GMW_Form::set_default_values()`, where the form is marked as submitted and `get_form_values()` captures `$_SERVER['QUERY_STRING']`.
3. The `gmw_get_form_values()` function parses the query string without a whitelist filter, leaving the `swlatlng` parameter intact.
4. The application passes the parameters through `parse_query_args()`, copying `gmw_swlatlng` and `gmw_nelatlng` into the search arguments.
5. The vulnerable `gmw_get_locations_within_boundaries_sql()` function explodes the southwest coordinate string using commas and directly interpolates the values into the SQL `WHERE` clause without parameterization or validation.
6. The resulting query is executed via `WP_Query` and `$wpdb->get_results()`, triggering delayed responses or returning boolean evaluation oracles through the embedded `total_results` count configuration JSON.

## Impact

Successful exploitation grants arbitrary read access to the WordPress database, enabling the exfiltration of password hashes from the `wp_users` table, configuration options, security keys, and data stored by third-party plugins.

## Recommendation

- Update the GEO my WordPress plugin to version 4.5.5.1 or later.
- Audit web server access logs for anomalous GET requests containing SQL syntax or function calls targeting WordPress pages utilizing the GEO my WordPress shortcode.
