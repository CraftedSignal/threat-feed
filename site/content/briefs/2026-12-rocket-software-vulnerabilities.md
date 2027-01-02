---
brief_id: brief-2026-12-31-rocket-software-vulnerabilities
event_id: brief-2026-12-31-rocket-software-vulnerabilities
revision: 3
activity_at: "2026-12-31T13:46:28Z"
revision_history:
  - revision: 2
    at: "2027-01-01T13:02:42Z"
    checksum: sha256:7ae4bb776739d1c4356ed36d50864d1f3f48dae0f2da1c7d44b121b74581c4a2
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 3
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:60349ca3f0c53ba5a032f34e2b9ef265b4b4cdeb7d34c3fd1915c6c7b7bc73a1
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Rocket Terminal Emulator Web Edition and Web Deployment Manager: Multiple Vulnerabilities'
slug: 2026-12-rocket-software-vulnerabilities
description: Rocket Terminal Emulator Web Edition and Rocket Web Deployment Manager contain multiple vulnerabilities that may allow unauthorized access, authentication bypass, or system control.
date: "2026-12-31T13:46:28Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-31T13:46:28Z"
  confidence: high
source_assessment: {}
cpes:
  - cpe:2.3:a:rocketsoftware:rocket_terminal_emulator:*:*:*:*:web:*:*:*
vendors:
  - Rocket Software
products:
  - Rocket Terminal Emulator Web Edition (RTE Web)
  - Rocket Web Deployment Manager (WDM)
cves:
  - id: CVE-2026-155261
    cvss: 7.2
    epss: 0.01601
    kev: true
    kev_status: "true"
  - id: CVE-2026-161293
    cvss: 7.3
    epss: 0.00935
    kev_status: "false"
  - id: CVE-2026-161294
    cvss: 7.3
    epss: 0.00935
    kev_status: "false"
  - id: CVE-2026-161295
    cvss: 8.1
    epss: 0.00466
    kev_status: "false"
  - id: CVE-2026-161296
    kev_status: "false"
  - id: CVE-2026-161297
    kev_status: "false"
  - id: CVE-2026-161299
    cvss: 7.6
    epss: 0.00368
    kev_status: "false"
  - id: CVE-2026-161300
    kev_status: "false"
  - id: CVE-2026-161301
    cvss: 3.7
    epss: 0.00401
    kev_status: "false"
  - id: CVE-2026-161302
    cvss: 9.1
    epss: 0.00411
    kev_status: "false"
  - id: CVE-2026-161303
    kev_status: "false"
references:
  - https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/IT/white/2026/va-26-351-01.json
  - https://community.rocketsoftware.com/rocket-host-access-24/rocket-te-web-rte-web-and-rocket-web-deployment-manager-wdm-security-vulnerability-36712
---

## Overview
Rocket Software has disclosed multiple vulnerabilities affecting Rocket Terminal Emulator Web Edition (RTE Web) and Rocket Web Deployment Manager (WDM). These flaws involve unauthenticated access, authentication bypass, and potential for remote system control.

## Attack Chain
Multiple vulnerabilities can be chained to gain unauthorized access or elevate privileges. 
- CVE-2026-155261 allows remote, unauthenticated proxying of WebSocket TCP connections. In version 10.3.x, these connections are restricted to pre-existing profiles unless those profiles are modified via other vulnerabilities.
- CVE-2026-161293 and CVE-2026-161294 allow remote, unauthenticated authentication bypass via arbitrary or specially crafted headers, enabling access to specific API routes.
- CVE-2026-161295, CVE-2026-161296, CVE-2026-161297, CVE-2026-161301, CVE-2026-161302, and CVE-2026-161303 describe further weaknesses involving hard-coded tokens, JWT keys, disabled authentication on services, LDAP injection, and unauthorized account creation.
- CVE-2026-161299 and CVE-2026-161300 involve directory traversal allowing file writes, which require authentication.

## Impact
Successful exploitation can allow an attacker to proxy connections to otherwise unreachable networks, authenticate as a user, create accounts, perform LDAP injection, or execute administrative API actions. Worst-case scenarios may allow full control of the target system.

## Recommendation
Upgrade to version 10.3.1.5 or later.
