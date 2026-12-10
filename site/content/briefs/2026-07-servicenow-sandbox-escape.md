---
brief_id: brief-2026-07-servicenow-sandbox-escape
event_id: brief-2026-07-servicenow-sandbox-escape
revision: 2
activity_at: "2026-12-10T02:00:39Z"
revision_history:
  - revision: 2
    at: "2026-12-10T02:00:39Z"
    checksum: sha256:d578b9d7aeea60147fffbc2f8605af1a60f5a75806d02a7b374c5713373431f6
    summary: poc_available
    changed_fields:
      - affected_products
      - affected_vendors
      - cve_verification
      - cves
      - has_poc
      - lastmod
      - poc_references
      - priority
      - priority_score
      - priority_signals
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=C42AA569-9074-5FF4-AA08-65D40E8A4B24&utm_source=rss&utm_medium=rss
title: ServiceNow Critical Sandbox Escape Vulnerability (CVE-2026-6875)
slug: 2026-07-servicenow-sandbox-escape
description: ServiceNow has released a security advisory addressing CVE-2026-6875, a critical sandbox escape vulnerability affecting multiple product versions including Brazil, Australia, Zurich, and Yokohama, which could allow an attacker to bypass security boundaries and execute arbitrary code with elevated privileges.
date: "2026-07-14T14:38:44Z"
lastmod: "2026-12-10T01:59:48Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=C42AA569-9074-5FF4-AA08-65D40E8A4B24&utm_source=rss&utm_medium=rss
tags:
  - vulnerability
  - servicenow
  - cloud
vendors:
  - Fortinet
  - ServiceNow
products:
  - Australia (prior to Australia Patch 2)
  - Brazil (prior to Brazil EA)
  - Brazil (prior to Brazil GA)
  - FortiAuthenticator
  - FortiClient EMS
  - FortiOS
  - FortiPAM
  - FortiProxy
  - FortiSandbox
  - FortiSASE
  - FortiSIEM
  - FortiSwitch Manager
  - FortiSwitch-Manager Agentless SSL-VPN
  - ServiceNow AI platform
  - Yokohama (prior to Yokohama Patch 12 Hot Fix 1b)
  - Yokohama (prior to Yokohama Patch 13)
  - Zurich (prior to Zurich Patch 7b)
  - Zurich (prior to Zurich Patch 9)
cve_verification:
  CVE-2026-6875:
    status: verified
    source: nvd
    checked_at: 2026-12-10T01:59:48.533684298Z
  CVE-2026-14902:
    status: verified
    source: nvd
    checked_at: 2026-12-10T01:59:48.035711397Z
  CVE-2026-14903:
    status: verified
    source: nvd
    checked_at: 2026-12-10T01:59:48.263449063Z
cves:
  - id: CVE-2026-6875
    epss: 0.78461
    kev_status: "false"
  - id: CVE-2026-14902
    cvss: 4
    epss: 0.00429
    kev_status: "false"
  - id: CVE-2026-14903
    cvss: 7.7
    epss: 0.01042
    kev_status: "false"
references:
  - https://cyber.gc.ca/en/alerts-advisories/servicenow-security-advisory-av26-693
  - https://support.servicenow.com/kb?id=kb_article_view&sysparm_article=KB3137947
  - https://www.securityweek.com/vulnerabilities-patched-by-fortinet-ivanti-servicenow/
  - https://sploitus.com/exploit?id=C42AA569-9074-5FF4-AA08-65D40E8A4B24&utm_source=rss&utm_medium=rss
updates:
  - at: "2026-07-15T11:05:50Z"
    level: L2
    summary: added CVE-2026-14902 +1
    sources:
      - securityweek
    source_urls:
      - https://www.securityweek.com/vulnerabilities-patched-by-fortinet-ivanti-servicenow/
  - at: "2026-12-10T01:59:48Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=C42AA569-9074-5FF4-AA08-65D40E8A4B24&utm_source=rss&utm_medium=rss
---

## Overview

On July 13, 2026, ServiceNow issued a security advisory (AV26-693) detailing a critical sandbox escape vulnerability, identified as CVE-2026-6875, within its AI Platform. This vulnerability affects several versions across multiple product lines, specifically Brazil (prior to EA and GA releases), Australia (prior to Patch 2), Zurich (prior to Patch 7b and Patch 9), and Yokohama (prior to Patch 12 Hot Fix 1b and Patch 13). A sandbox escape allows an attacker to break out of a restricted execution environment, potentially gaining unauthorized access to underlying systems or sensitive data with higher privileges. While the advisory does not specify observed exploitation in the wild, the critical nature of a sandbox escape warrants immediate attention for organizations utilizing these ServiceNow products to prevent potential data compromise, system disruption, or further network infiltration.

## Impact

Successful exploitation of CVE-2026-6875 could allow an attacker to bypass the security restrictions of the ServiceNow AI Platform's sandbox environment. This could lead to unauthorized access to sensitive data, execution of arbitrary code outside the sandbox, or escalation of privileges on the affected ServiceNow instance. While no specific victims or attack campaigns have been detailed in the advisory, any organization using the vulnerable versions of ServiceNow Brazil, Australia, Zurich, or Yokohama platforms is at risk of severe impact, including data breaches, system integrity compromise, and operational disruption if the vulnerability is exploited by a malicious actor.

## Recommendation

* Review the ServiceNow Security Advisory (KB3137947) linked in this brief immediately to understand the specific affected versions and apply the necessary patches for CVE-2026-6875.
* Apply the recommended updates to your ServiceNow Brazil instances (prior to Brazil EA and Brazil GA), Australia instances (prior to Australia Patch 2), Zurich instances (prior to Zurich Patch 7b and Zurich Patch 9), and Yokohama instances (prior to Yokohama Patch 12 Hot Fix 1b and Yokohama Patch 13).
* Ensure that all ServiceNow platforms are kept up-to-date with the latest security patches to mitigate known vulnerabilities.
