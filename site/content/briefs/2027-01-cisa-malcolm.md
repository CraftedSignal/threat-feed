---
brief_id: brief-2027-01-02-cisa-malcolm
event_id: brief-2027-01-02-cisa-malcolm
revision: 2
activity_at: "2027-01-02T08:49:35Z"
revision_history:
  - revision: 2
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:e2fb2ddb6015da19647416174a538f10fe8ea706d2b833682a2945ac3d95e11e
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'CISA Malcolm: Multiple vulnerabilities (CVE-2026-140285, CVE-2026-140286, CVE-2026-140287, CVE-2026-140288, CVE-2026-140296, CVE-2026-140305, CVE-2026-140308, CVE-2026-140309, CVE-2026-140310, CVE-2026-140311)'
slug: 2027-01-cisa-malcolm
description: Multiple vulnerabilities in CISA Malcolm prior to version 26.10.0 allow an attacker to access unauthorized information, obtain credentials, and cause a denial-of-service condition.
date: "2027-01-02T08:49:35Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Checked against CISA ICS advisory and CVE entries.
cpes:
  - cpe:2.3:a:cisa:malcolm:*:*:*:*:*:*:*:*
tags:
  - ics
  - vulnerability
  - malcolm
  - cisa
vendors:
  - CISA
products:
  - Malcolm
product_versions:
  - product: Malcolm
    range: < 26.10.0
affected_os:
  - Linux
cves:
  - id: CVE-2026-140285
    epss: 0.00652
    kev_status: "false"
  - id: CVE-2026-140286
    epss: 0.00476
    kev_status: "false"
  - id: CVE-2026-140287
    cvss: 2.2
    epss: 0.0056
    kev_status: "false"
  - id: CVE-2026-140288
    cvss: 6.8
    epss: 0.00371
    kev_status: "false"
  - id: CVE-2026-140296
    epss: 0.00544
    kev_status: "false"
  - id: CVE-2026-140305
    cvss: 3.3
    epss: 0.00269
    kev_status: "false"
  - id: CVE-2026-140308
    epss: 0.00688
    kev_status: "false"
  - id: CVE-2026-140309
    cvss: 7.1
    epss: 0.00325
    kev_status: "false"
  - id: CVE-2026-140310
    cvss: 7.1
    epss: 0.00361
    kev_status: "false"
  - id: CVE-2026-140311
    epss: 0.00673
    kev_status: "false"
references:
  - https://www.cisa.gov/news-events/ics-advisories/icsa-26-349-01
  - https://cveawg.mitre.org/api/cve/CVE-2026-140285
  - https://cveawg.mitre.org/api/cve/CVE-2026-140286
  - https://cveawg.mitre.org/api/cve/CVE-2026-140287
  - https://cveawg.mitre.org/api/cve/CVE-2026-140288
  - https://cveawg.mitre.org/api/cve/CVE-2026-140296
  - https://cveawg.mitre.org/api/cve/CVE-2026-140305
  - https://cveawg.mitre.org/api/cve/CVE-2026-140308
  - https://cveawg.mitre.org/api/cve/CVE-2026-140309
  - https://cveawg.mitre.org/api/cve/CVE-2026-140310
  - https://cveawg.mitre.org/api/cve/CVE-2026-140311
rules:
  - title: 'Detects exploitation of CVE-2026-140305: Direct Access to Malcolm htpasswd File'
    description: Detects local users directly reading the Malcolm htpasswd file (e.g., via cat), allowing offline password cracking of bcrypt hashes without application audit trails.
    platform: sigma
    severity: high
    tactics:
      - credential_access
    techniques:
      - T1003
    data_sources:
      - process_creation
      - linux
  - title: 'Detects exploitation of CVE-2026-140311: Malcolm Stored Cross-Site Scripting via File Restoration'
    description: Detects requests to the Malcolm file restoration endpoint serving uploaded HTML files containing scripts, executing stored XSS in victim sessions.
    platform: sigma
    severity: high
    tactics:
      - collection
    techniques:
      - T1185
    data_sources:
      - webserver
rules_count: 2
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Upgrade CISA Malcolm to Version 26.10.0 or later.
      owner: IT Operations
      due: 7d
      evidence: The vulnerabilities were patched in Malcolm Version 26.10.0.
  mitigation_plan:
    - priority: immediate
      action: Upgrade CISA Malcolm to Version 26.10.0
      owner: IT Operations
      addresses: CVE-2026-140285, CVE-2026-140286, CVE-2026-140287, CVE-2026-140288, CVE-2026-140296, CVE-2026-140305, CVE-2026-140308, CVE-2026-140309, CVE-2026-140310, CVE-2026-140311
      evidence: The vulnerabilities were patched in Malcolm Version 26.10.0.
---

## Overview

CISA released an advisory detailing multiple vulnerabilities affecting CISA Malcolm prior to Version 26.10.0. The issues include hard-coded credentials in the WISE configuration interface (CVE-2026-140285), missing client certificate authentication on the Beats listener port 5044 (CVE-2026-140286), link following via the SFTP upload service (CVE-2026-140287), improper certificate validation in Nginx Lua client during Keycloak integration (CVE-2026-140288), worker exhaustion via the readiness endpoint (CVE-2026-140296), local unprivileged access to htpasswd credentials (CVE-2026-140305), credential exposure in build arguments and image history (CVE-2026-140308), link following during package installation hooks (CVE-2026-140309), path traversal during configuration file import (CVE-2026-140310), and cross-site scripting via uploaded HTML files (CVE-2026-140311). No known public exploitation specifically targeting these vulnerabilities has been reported to CISA.

## Impact

Successful exploitation could allow an attacker to access unauthorized information, obtain credentials, and cause a denial-of-service condition across deployed instances.

## Recommendation

- Upgrade CISA Malcolm to Version 26.10.0 or later to address all listed CVEs.
- Minimize network exposure for all control system devices and systems, ensuring they are not accessible directly from the internet.
- Locate control system networks and remote devices behind firewalls, isolating them from business networks.
