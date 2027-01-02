---
brief_id: brief-2026-10-14-cisa-kev-update
event_id: brief-2026-10-14-cisa-kev-update
revision: 4
activity_at: "2027-01-02T08:53:38Z"
revision_history:
  - revision: 2
    at: "2027-01-02T08:09:41Z"
    checksum: sha256:0d2d603a265e3a48cc89247b33b2ab229585acccc8af876331068461968b7eca
    summary: exploited:true; poc_available; KEV CVE-2026-105134; ahsaycbs version <= 10.3.4.44; OS linux; OS windows
    changed_fields:
      - action_plan
      - affected_os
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
      - references
      - rules
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-JONATHAN1010-CVE-2026-105134&utm_source=rss&utm_medium=rss
  - revision: 3
    at: "2027-01-02T08:53:38Z"
    checksum: sha256:34286715610443affb916ba110c9593b1c7e813cd89dafa0d340596e558c61e4
    summary: KEV CVE-2026-0322; KEV CVE-2026-76519; KEV CVE-2026-105133
    changed_fields:
      - cves
      - lastmod
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 4
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:fea7bad8174eec5f500c142fe796400f7d98950e53276da906707c6f771873a3
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'AhsayCBS: Replication Receiver unauthenticated remote code execution (CVE-2026-105134)'
slug: 2026-10-cisa-kev-update
description: AhsayCBS is vulnerable to unauthenticated remote code execution via a JSON API authentication bypass combined with a path traversal flaw in the Replication Receiver component that allows writing a JSP webshell, which has been exploited in the wild per the October 2026 Huntress report.
date: "2026-10-14T20:49:20Z"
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
  observed_at: "2027-01-02T07:26:35Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:ahsay:ahsaycbs:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-JONATHAN1010-CVE-2026-105134&utm_source=rss&utm_medium=rss
tags:
  - vulnerability-management
  - cisa-kev
  - patch-management
  - cve
  - rce
  - path-traversal
  - auth-bypass
  - webshell
  - backup-server
vendors:
  - Ahsay
  - Cisco
  - Palo Alto Networks
products:
  - AhsayCBS
  - PAN-OS
  - Secure Email Gateway
product_versions:
  - product: AhsayCBS
    range: <= 10.3.4.44
affected_os:
  - Windows
  - Linux
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: CISA has added four new vulnerabilities to its Known Exploited Vulnerabilities (KEV) Catalog, based on evidence of active exploitation.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1505
    technique_name: Server Software Component
    subtechnique_id: T1505.003
    subtechnique_name: Web Shell
    evidence: A UserHome of ../../webapps/rps walks the write directory out of the receiver home and into the live, web-served application... writes the webshell.
    confidence_band: high
cves:
  - id: CVE-2026-0322
    epss: 0.02937
    kev: true
    kev_status: "true"
  - id: CVE-2026-76519
    cvss: 9.8
    kev: true
    kev_status: "true"
  - id: CVE-2026-105133
    cvss: 7.3
    epss: 0.84478
    kev: true
    kev_status: "true"
  - id: CVE-2026-105134
    cvss: 10
    epss: 0.88124
    kev: true
    kev_status: "true"
references:
  - https://www.cisa.gov/news-events/alerts/2026/10/14/cisa-adds-four-known-exploited-vulnerabilities-catalog
  - https://www.cve.org/CVERecord?id=CVE-2026-0322
  - https://www.cve.org/CVERecord?id=CVE-2026-76519
  - https://www.cve.org/CVERecord?id=CVE-2026-105133
  - https://www.cve.org/CVERecord?id=CVE-2026-105134
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-3947
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-JONATHAN1010-CVE-2026-105134
  - https://cveawg.mitre.org/api/cve/CVE-2026-105134
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-JONATHAN1010-CVE-2026-105134&utm_source=rss&utm_medium=rss
rules:
  - title: AhsayCBS Java Process Spawning Command Shell
    description: 'Detects exploitation of CVE-2026-105134: AhsayCBS Java/Tomcat process spawning a command interpreter (cmd.exe or powershell.exe), indicating potential remote code execution via deployed webshells.'
    platform: sigma
    severity: high
    tactics:
      - execution
    techniques:
      - T1059
      - T1059.003
    data_sources:
      - process_creation
      - windows
  - title: AhsayCBS Webshell Access with Command Parameters
    description: 'Detects exploitation of CVE-2026-105134: HTTP requests accessing JSP files under the AhsayCBS replication receiver application (/rps/) with command execution parameters.'
    platform: sigma
    severity: high
    tactics:
      - execution
    techniques:
      - T1190
      - T1505
      - T1505.003
    data_sources:
      - webserver
rules_count: 2
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Patch CVE-2026-0322, CVE-2026-76519, CVE-2026-105133, and CVE-2026-105134 on all affected assets.
      owner: IT Operations
      due: 24h
      evidence: CISA BOD 26-04 requirement for prioritized rapid remediation of KEV catalog items.
    - action: Upgrade AhsayCBS to version 9.15.2.70 or 10.3.4.45 immediately to resolve CVE-2026-105134.
      due: 24h
      evidence: Upgrading to version 9.15.2.70 and 10.3.4.45 is able to resolve this issue.
  hunt_leads:
    - lead: Hunt for unauthenticated HTTP requests to JSON API endpoints containing FromServlet=Y and subsequent calls to UpdateReceivers.do or rpsfile uploads.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - Tomcat application logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The JSON API base class skips its credential check when the request body carries FromServlet=Y, an auth-bypassed call to /rps/api/json/UpdateReceivers.do creates a replication receiver...
  mitigation_plan:
    - priority: immediate
      action: Apply vendor-supplied security updates for PAN-OS, Secure Email Gateway, and AhsayCBS.
      owner: IT Operations
      addresses: CVE-2026-0322, CVE-2026-76519, CVE-2026-105133, CVE-2026-105134
      evidence: CISA KEV Catalog remediation guidance.
    - priority: immediate
      action: Apply vendor hotfixes version 9.15.2.70 for branch 9 or version 10.3.4.45 for branch 10 of AhsayCBS.
      owner: IT Operations
      addresses: CVE-2026-105134
      evidence: Upgrading to version 9.15.2.70 and 10.3.4.45 is able to resolve this issue.
  gaps:
    - Lack of granular telemetry on endpoint file writes without specialized web server logging.
updates:
  - at: "2027-01-02T08:08:01Z"
    level: L3
    summary: exploited:true; poc_available; KEV CVE-2026-105134; ahsaycbs version <= 10.3.4.44; OS linux; OS windows
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-JONATHAN1010-CVE-2026-105134&utm_source=rss&utm_medium=rss
  - at: "2027-01-02T08:52:49Z"
    level: L3
    summary: KEV CVE-2026-0322; KEV CVE-2026-76519; KEV CVE-2026-105133
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

AhsayCBS up to version 9.15.2.69 and version 10.3.4.44 is vulnerable to an unauthenticated remote code execution vulnerability chain. The flaw involves an authentication bypass in the JSON API component (CVE-2026-105133) where appending the parameter "FromServlet":"Y" to request bodies skips credential checks, allowing attackers to interact with internal API endpoints. This is chained with a path traversal vulnerability in the Replication Receiver component (CVE-2026-105134), specifically within the file service handling uploaded content. By manipulating request headers such as UserHome and TopDir, an attacker can bypass system-folder restrictions and write a JSP webshell directly into live web application directories, enabling arbitrary OS command execution as the underlying service account.

## Attack Chain

- An unauthenticated attacker sends an HTTP POST request to a JSON API endpoint such as `/obs/api/json/ListSystemUsers.do` or `/rps/api/json/ListReceiver.do` with `{"FromServlet":"Y"}` in the request body to bypass authentication checks.
- The attacker submits a POST request to `/rps/api/json/UpdateReceivers.do` with an ID of 0 and custom credentials to create an unauthorized V7 replication receiver.
- The attacker issues a PUT request to `/rps/obs7/rpsfile/upload` containing base64-encoded custom request headers and a JSP webshell payload.
- The file service processes the upload and uses attacker-controlled path headers without enforcing the system-folder denylist, resulting in the webshell being written outside the receiver home into `<install>/webapps/rps`.
- The attacker sends an HTTP GET request to the deployed JSP webshell with a command parameter to execute arbitrary OS commands as the AhsayCBS service account.

## Impact

Successful exploitation results in full remote code execution on the affected AhsayCBS server, executing commands as SYSTEM on Windows or root on Linux. This allows complete compromise of the backup server infrastructure, data access, and underlying host.

## Recommendation

- Upgrade AhsayCBS immediately to version 9.15.2.70 (for branch 9) or version 10.3.4.45 (for branch 10); v7 and v8 installations must first upgrade to version 9.15.0.0 before applying the hotfix, as earlier patch iterations such as 9.15.2.59 and 10.3.4.0 did not properly resolve the security vulnerabilities.
- Restrict network access to the AhsayCBS administration and Replication Receiver endpoints (such as `/rps/api/json/` and `/rps/obs7/rpsfile`) to trusted internal management networks or VPNs.
- Collect and monitor web access logs for HTTP POST and PUT requests targeting `UpdateReceivers.do` and `rpsfile` containing the `FromServlet=Y` parameter or unexpected directory traversal patterns in headers.
