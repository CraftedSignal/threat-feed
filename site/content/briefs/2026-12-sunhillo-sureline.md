---
brief_id: brief-2026-12-10-sunhillo-sureline
event_id: brief-2026-12-10-sunhillo-sureline
revision: 3
activity_at: "2026-12-10T19:32:37Z"
revision_history:
  - revision: 2
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:39cc1a1ea248ca9ea06b6a93ca987bd2f1b9b3c0dabc981f86a486643474212f
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 3
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:d7e0ef3ae531ebf5b0ac6645089ee5ed1efa3c7f90194425d5b5b77cd25beb2b
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Sunhillo SureLine: Multiple Vulnerabilities'
slug: 2026-12-sunhillo-sureline
description: Sunhillo SureLine versions prior to 9.1.5 contain multiple vulnerabilities enabling unauthenticated or authenticated attackers to achieve root-level system compromise.
date: "2026-12-10T19:32:37Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: not_observed
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:sunhillo:sureline:*:*:*:*:*:*:*:*
tags:
  - vulnerability
  - critical-infrastructure
vendors:
  - Sunhillo Corporation
products:
  - SureLine
product_versions:
  - product: SureLine
    range: < 9.1.5
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Sunhillo SureLine before 9.1.5 contains a path traversal vulnerability in the radarUpdater.cgi endpoint that allows unauthenticated remote attackers to read arbitrary files
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Sunhillo SureLine before 9.1.5 contains an OS command injection vulnerability in the networkDiag.cgi endpoint that allows an authenticated remote attacker with any web account to execute arbitrary commands as root
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1078
    technique_name: Valid Accounts
    evidence: Attackers can guess default account names such as Admin or sftp_user and submit a forged username cookie to satisfy the login check
cves:
  - id: CVE-2026-105819
    kev_status: "false"
  - id: CVE-2026-112350
    epss: 0.01197
    kev_status: "false"
  - id: CVE-2026-112351
    epss: 0.01399
    kev_status: "false"
  - id: CVE-2026-112352
    epss: 0.01717
    kev_status: "false"
  - id: CVE-2026-119676
    epss: 0.01179
    kev_status: "false"
  - id: CVE-2026-91031
    epss: 0.03734
    kev_status: "false"
references:
  - https://cveawg.mitre.org/api/cve/CVE-2026-112350
  - https://cveawg.mitre.org/api/cve/CVE-2026-112351
  - https://cveawg.mitre.org/api/cve/CVE-2026-112352
  - https://www.cisa.gov/news-events/ics-advisories/icsa-26-344-05
  - https://www.sunhillo.com/support/
action_plan:
  hunt_leads:
    - lead: Monitor web server access logs for anomalous requests to 'radarUpdater.cgi' containing directory traversal sequences (e.g., ../) or attempts to access sensitive system files like '/etc/shadow' or SSH/TLS private keys.
      technique_id: T1190
      data_needed:
        - web_server_access_logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Sunhillo SureLine before 9.1.5 contains a path traversal vulnerability in the radarUpdater.cgi endpoint that allows unauthenticated remote attackers to read arbitrary files.
    - lead: Search process execution logs for root-level shell commands originating from the web server process user account, specifically identifying processes spawned after interaction with 'networkDiag.cgi' containing encoded metacharacters like '%0a' or '%26'.
      technique_id: T1059
      data_needed:
        - process_execution_logs
        - web_server_access_logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Sunhillo SureLine before 9.1.5 contains an OS command injection vulnerability in the networkDiag.cgi endpoint that allows an authenticated remote attacker with any web account to execute arbitrary commands as root.
    - lead: Review authentication logs for web session creation patterns that deviate from standard login workflows, specifically looking for sessions instantiated without a random identifier or occurring for default accounts ('Admin', 'sftp_user') that lack corresponding initial login verification events.
      technique_id: T1078
      data_needed:
        - authentication_logs
        - web_session_logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Attackers can guess default account names such as Admin or sftp_user and submit a forged username cookie to satisfy the login check.
---

## Overview
Sunhillo SureLine contains multiple vulnerabilities affecting versions prior to 9.1.5, which can lead to system compromise with root privileges.

## Vulnerabilities
- CVE-2026-105819: SureLine devices contain a hard-coded secret used in the technical support menu, allowing any user with access to the menu via SSH, telnet, or serial console to break out to a root shell.
- CVE-2026-112350: A path traversal vulnerability in the 'radarUpdater.cgi' endpoint allows unauthenticated remote attackers to read arbitrary files with root privileges.
- CVE-2026-112351: An OS command injection vulnerability in 'networkDiag.cgi' allows an authenticated remote attacker to execute arbitrary commands as root by injecting shell metacharacters into the ipAddr or dnsAddr parameters.
- CVE-2026-112352: An authentication bypass vulnerability allows an unauthenticated remote attacker to impersonate any user with an active web session by forging a session cookie.
- CVE-2026-119676: An arbitrary command execution vulnerability exists through the placement of a malicious configuration file, which is executed as root when the primary process daemon starts.
- CVE-2026-91031: The product is vulnerable to command injection as root through a vulnerable Common Gateway Interface script, exploitable by an unauthenticated user.

## Impact
Successful exploitation of these vulnerabilities can result in unauthorized access, execution of arbitrary commands as root, and full system compromise.

## Recommendation
Sunhillo advises users to upgrade to version 9.1.5 to address these vulnerabilities.
