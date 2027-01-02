---
brief_id: brief-2026-06-dbgate-authenticated-rce
event_id: brief-2026-06-dbgate-authenticated-rce
revision: 2
activity_at: "2026-06-14T13:43:06Z"
revision_history:
  - revision: 2
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:9f798f394559e84d42072d37dc302def244cdafa27c18dea0535f86eeb16f495
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'DbGate: Authenticated Remote Code Execution via functionName parameter (CVE-2026-47670)'
slug: 2026-06-dbgate-authenticated-rce
description: A public exploit has been published for CVE-2026-47670, an authenticated remote code execution vulnerability in DbGate versions 7.1.8 and prior.
date: "2026-06-14T13:43:06Z"
lastmod: "2027-01-02T08:06:18Z"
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
  validation_status: Checked against CVE record description and vendor advisory data.
cpes:
  - cpe:2.3:a:dbgate:dbgate:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=B465A130-C879-5825-89F0-6EB7CB8DCEBD&utm_source=rss&utm_medium=rss
  - https://sploitus.com/exploit?id=31B26C12-314B-5BB0-B03A-CEADE059A841&utm_source=rss&utm_medium=rss
tags:
  - rce
  - code-injection
  - authenticated-rce
  - dbgate
  - javascript
  - privilege-escalation
  - web-application
  - vulnerability
  - public-exploit
  - cve-2026-47670
vendors:
  - DbGate
products:
  - DbGate
product_versions:
  - product: dbgate
    range: < 7.1.9
  - product: DbGate
    range: <= 7.1.4
affected_os:
  - Alpine Linux
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.007
    subtechnique_name: JavaScript
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.004
    subtechnique_name: Unix Shell
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1078
    technique_name: Valid Accounts
    subtechnique_id: T1078.003
    subtechnique_name: Local Accounts
cves:
  - id: CVE-2026-47670
    epss: 0.01714
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-wm5r-5qp3-5vxf
  - https://sploitus.com/exploit?id=B465A130-C879-5825-89F0-6EB7CB8DCEBD&utm_source=rss&utm_medium=rss
  - https://sploitus.com/exploit?id=31B26C12-314B-5BB0-B03A-CEADE059A841&utm_source=rss&utm_medium=rss
  - https://cveawg.mitre.org/api/cve/CVE-2026-47670
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Upgrade DbGate to version 7.1.9 or later
      owner: IT Operations
      due: 24h
      evidence: Version 7.1.9 contains a patch.
  hunt_leads:
    - lead: Hunt for HTTP requests targeting the /runners/load-reader endpoint in web server or application logs.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - HTTP request URI and parameter logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Any user with valid DbGate credentials can execute arbitrary OS commands as root by exploiting an unsanitized functionName parameter in the /runners/load-reader endpoint.
  mitigation_plan:
    - priority: immediate
      action: Upgrade DbGate to version 7.1.9 or later
      owner: IT Operations
      addresses: CVE-2026-47670
      evidence: Version 7.1.9 contains a patch.
updates:
  - at: "2026-06-19T07:04:31Z"
    level: L2
    summary: poc_available; added CVE-2026-47670
    sources:
      - sploitus
  - at: "2027-01-02T08:06:18Z"
    level: L1
    summary: added coverage for dbgate (< 7.1.9)
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=31B26C12-314B-5BB0-B03A-CEADE059A841&utm_source=rss&utm_medium=rss
---

## Overview

DbGate versions 7.1.8 and prior are vulnerable to authenticated Remote Code Execution (RCE) tracked as CVE-2026-47670, carrying a CVSS score of 9.4. Any user with valid DbGate credentials can execute arbitrary operating system commands as root by exploiting an unsanitized `functionName` parameter in the `/runners/load-reader` endpoint. The `require = null` mitigation is trivially bypassed via dynamic `import()`. Version 7.1.9 contains a patch. A public exploit or proof of concept has been published on Sploitus, elevating the risk of exploitation for unpatched systems.

## Attack Chain

- An authenticated user with valid DbGate credentials targets the `/runners/load-reader` endpoint.
- The user supplies an unsanitized payload within the `functionName` parameter.
- The application processes the input, bypassing the `require = null` mitigation via dynamic `import()`.
- Arbitrary OS commands are executed with root privileges.

## Impact

Successful exploitation allows authenticated attackers to execute arbitrary OS commands as root, leading to a complete compromise of the underlying host operating system and database management environment.

## Recommendation

- Upgrade DbGate to version 7.1.9 or later to address CVE-2026-47670.
- Review access controls and audit valid user credentials within DbGate to restrict unauthorized administrative usage.
- Monitor network traffic and web server access logs for anomalous requests to the `/runners/load-reader` endpoint.
