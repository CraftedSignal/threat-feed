---
brief_id: brief-2026-07-planyo-wordpress-ssrf-lfi
event_id: brief-2026-07-planyo-wordpress-ssrf-lfi
revision: 3
activity_at: "2027-01-02T05:27:26Z"
revision_history:
  - revision: 2
    at: "2027-01-02T05:27:26Z"
    checksum: sha256:ca41d50112b4c38feae0da3530b815116565c0a62c988c7bd07c162905ee419b
    summary: 'added detection rule: CVE-2026-3576 Planyo Online Reservation System SSRF Arbitrary File Read'
    changed_fields:
      - action_plan
      - affected_products
      - affected_vendors
      - content
      - cpes
      - cves
      - exploitation_evidence
      - lastmod
      - poc_references
      - priority_score
      - priority_signals
      - qa_status
      - references
      - rules
      - source_assessment
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-ANIRBALA98-CVE-2026-3576&utm_source=rss&utm_medium=rss
  - revision: 3
    at: "2027-01-02T06:47:53Z"
    checksum: sha256:f68966e319360383605e76e186c0dbd82e1d53e2d2cf19172a2d1d5f5d30d2d7
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Planyo Online Reservation System: Arbitrary File Read via SSRF (CVE-2026-3576)'
slug: 2026-07-planyo-wordpress-ssrf-lfi
description: The Planyo Online Reservation System plugin for WordPress through version 3.0 contains an unauthenticated Server-Side Request Forgery vulnerability in the ulap.php AJAX proxy, allowing attackers to read arbitrary local files.
date: "2026-07-11T05:20:30Z"
lastmod: "2027-01-02T05:26:39Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Verified against CVE record and exploit tool description.
cpes:
  - cpe:2.3:a:xtreeme:planyo_online_reservation_system:*:*:*:*:*:wordpress:*:*
has_poc: true
poc_references:
  - https://www.exploit-db.com/exploits/52636
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-ANIRBALA98-CVE-2026-3576&utm_source=rss&utm_medium=rss
tags:
  - wordpress
  - plugin
  - ssrf
  - lfi
  - web-application
  - cve
  - arbitrary-file-read
  - cve-2026-3576
vendors:
  - Planyo
  - WordPress
  - xtreeme
products:
  - Planyo Online Reservation System
  - Planyo Online Reservation System plugin <= 3.0
product_versions:
  - product: Planyo Online Reservation System
    range: <= 3.0
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1005
    technique_name: Data from Local System
    evidence: This makes it possible for unauthenticated attackers to supply a file:// URL (e.g., file://localhost/etc/passwd) [...] allowing the attacker to read arbitrary local files on the server and have their contents returned in the HTTP response.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: The Planyo Online Reservation System plugin for WordPress is vulnerable to Server-Side Request Forgery leading to Local File Inclusion in all versions up to, and including, 3.0. The ulap.php file acts as an AJAX proxy and is directly accessible without WordPress bootstrapping or any authentication.
    confidence_band: high
cves:
  - id: CVE-2026-3576
    cvss: 7.2
    epss: 0.17765
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-3576
  - https://www.exploit-db.com/exploits/52636
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-ANIRBALA98-CVE-2026-3576&utm_source=rss&utm_medium=rss
  - https://cveawg.mitre.org/api/cve/CVE-2026-3576
  - https://www.planyo.com/wordpress-reservation-system/
  - https://plugins.svn.wordpress.org/planyo-online-reservation-system/tags/2.9/
  - https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/gather/wp_planyo_lfi_cve_2026-3576.rb
  - https://anirbala98.medium.com/from-source-code-to-exploit-understanding-cve-2026-3576-3fa9754bd8d3
rules:
  - title: CVE-2026-3576 Planyo Online Reservation System SSRF Arbitrary File Read
    description: 'Detects exploitation of CVE-2026-3576: HTTP requests to the Planyo Online Reservation System WordPress plugin containing the ulap_url parameter with a file scheme or file reference, indicative of SSRF arbitrary file read attempts.'
    platform: sigma
    severity: high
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
    - SOC
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Upgrade Planyo Online Reservation System plugin to version 3.1 or later
      owner: IT Operations
      due: 24h
      evidence: Обновите плагин до версии 3.1.
  hunt_leads:
    - lead: Hunt for HTTP requests targeting ulap.php within the Planyo Online Reservation System plugin path containing file:// URI patterns or parameters attempting local file traversal.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - HTTP request parameters
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The ulap.php file acts as an AJAX proxy and is directly accessible without WordPress bootstrapping or any authentication... making it possible for unauthenticated attackers to supply a file:// URL.
  mitigation_plan:
    - priority: immediate
      action: Upgrade Planyo Online Reservation System to version 3.1
      owner: IT Operations
      addresses: CVE-2026-3576
      evidence: Обновите плагин до версии 3.1.
  gaps:
    - Host-specific web application firewall rule coverage for file:// protocol injection via AJAX proxy parameters.
updates:
  - at: "2026-08-11T14:05:55Z"
    level: L2
    summary: poc_available
    sources:
      - exploit-db
    source_urls:
      - https://www.exploit-db.com/exploits/52636
  - at: "2027-01-02T05:26:39Z"
    level: L1
    summary: 'added detection rule: CVE-2026-3576 Planyo Online Reservation System SSRF Arbitrary File Read'
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-ANIRBALA98-CVE-2026-3576&utm_source=rss&utm_medium=rss
---

## Overview

The Planyo Online Reservation System plugin for WordPress is vulnerable to Server-Side Request Forgery leading to Local File Inclusion in all versions up to, and including, 3.0. The ulap.php file acts as an AJAX proxy and is directly accessible without WordPress bootstrapping or any authentication. The send_http_post() function validates the host of the provided URL against an allowlist that includes localhost, but critically fails to validate the URL scheme or protocol. This makes it possible for unauthenticated attackers to supply a file:// URL that bypasses the host allowlist check because parse_url() returns localhost as the host. The URL is then passed to curl_init() or fopen(), allowing the attacker to read arbitrary local files on the server and have their contents returned in the HTTP response, which can lead to the disclosure of sensitive files such as /etc/passwd and wp-config.php.

## Attack Chain

- An unauthenticated attacker sends an HTTP request directly to the ulap.php file in the Planyo Online Reservation System plugin without requiring WordPress bootstrapping or authentication.
- The attacker supplies a crafted file:// URL (such as file://localhost/etc/passwd) via the vulnerable parameter.
- The application validates the host against an allowlist containing localhost, but fails to validate the URL protocol scheme.
- The parse_url() function returns localhost as the host, allowing the request to pass the allowlist check.
- The URL is passed to curl_init() or fopen() functions which support the file:// protocol.
- The application reads the targeted local file and returns its contents in the HTTP response.

## Impact

Unauthenticated attackers can read arbitrary local files on the server hosting the WordPress installation, leading to potential exposure of sensitive system files like /etc/passwd and application configuration files like wp-config.php containing database credentials and authentication keys.

## Recommendation

- Upgrade the Planyo Online Reservation System plugin for WordPress to version 3.1 or later immediately.
- Restrict direct web access to the ulap.php script within the plugin directory via web server access controls if patching is delayed.
