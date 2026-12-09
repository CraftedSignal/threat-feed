---
brief_id: brief-2026-12-09-hp-advance-vulns
event_id: brief-2026-12-09-hp-advance-vulns
revision: 1
activity_at: "2026-12-09T16:12:26Z"
title: Multiple Vulnerabilities in HP Advance Products Could Allow for Remote Code Execution
slug: 2026-12-hp-advance-vulns
description: Multiple vulnerabilities have been discovered in HP Advance products that could allow for remote code execution on the server hosting the software.
date: "2026-12-09T16:12:26Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: not_observed
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:hp:advance_ac_prints_&_scan:*:*:*:*:*:*:*:*
  - cpe:2.3:a:hp:advance_gateway:*:*:*:*:*:*:*:*
  - cpe:2.3:a:hp:advance_output_central:*:*:*:*:*:*:*:*
tags:
  - remote-code-execution
vendors:
  - HP
products:
  - HP Advance AC Prints & Scan
  - HP Advance Gateway
  - HP Advance Output Central
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: 'Tactic: Initial Access (TA0001): Technique: Exploit Public-Facing Application (T1190):'
cves:
  - id: CVE-2026-136469
    kev_status: unknown
  - id: CVE-2026-136470
    kev_status: unknown
  - id: CVE-2026-136475
    kev_status: unknown
references:
  - https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150
  - https://support.hp.com/us-en/document/ish_16130490-16130543-16/hpsbpi04175
action_plan:
  hunt_leads:
    - lead: Monitor web server and application logs associated with HP Advance (AC Prints & Scan, Output Central, Gateway) for anomalous HTTP request patterns including directory traversal sequences, unexpected case variations in URI paths, or unusual resource requests indicative of SSRF attempts targeting the HP Advance server.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - Application server logs
        - HTTP request/response headers
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: 'Tactic: Initial Access (TA0001): Technique: Exploit Public-Facing Application (T1190): ... Path Traversal (CVE-2026-136469) ... Improper Handling of Case Sensitivity (CVE-2026-136470) ... Server-Side Request Forgery (CVE-2026-136475)'
---

## Overview
Multiple vulnerabilities have been discovered in HP Advance products, an enterprise print and scan management software suite. The most severe of these could allow for remote code execution on the HP Advance server hosting the software.

## Attack Chain
An attacker could exploit these vulnerabilities to execute code remotely. Depending on the privileges associated with the account running the software, an attacker could then install programs; view, change, or delete data; or create new accounts with full user rights.

## Impact
Successful exploitation could result in full system compromise. Accounts configured with fewer user rights may be less impacted than those operating with administrative user rights.

## Recommendation
Apply appropriate updates provided by HP to vulnerable systems. HP Advance AC Prints & Scan and HP Advance Gateway should be updated to version V1R4.0.28 or later. HP Advance Output Central should be updated to version V1R4.0.31 or later. Organizations should also apply the Principle of Least Privilege to all systems and services to minimize the potential impact of a successful attack.
