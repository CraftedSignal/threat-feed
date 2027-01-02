---
brief_id: brief-2027-01-02-siemens-simatic-s7-web-server-vulnerabilities
event_id: brief-2027-01-02-siemens-simatic-s7-web-server-vulnerabilities
revision: 1
activity_at: "2027-01-02T08:49:36Z"
title: 'Siemens SIMATIC S7 PLCs: Multiple web server input sanitization vulnerabilities (CVE-2026-63350, CVE-2026-63351, CVE-2026-63352, CVE-2026-63353, CVE-2026-63354, CVE-2026-63355, CVE-2026-63356, CVE-2026-63357)'
slug: 2027-01-siemens-simatic-s7-web-server-vulnerabilities
description: SIMATIC S7-1500 and related devices contain multiple vulnerabilities in the web server that allow an attacker to execute malicious code in an authorized user's browser session via crafted trace files and perform PLC operations within the scope of that user's authorization.
date: "2027-01-02T08:49:36Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Checked against CISA advisory and CVE program metric sources.
tags:
  - ics
  - scada
  - web-server
  - cve
  - vulnerability
vendors:
  - Siemens
products:
  - SIMATIC Drive Controller CPU 1504D TF (6ES7615-4DF10-0AB0)
  - SIMATIC Drive Controller CPU 1507D TF (6ES7615-7DF10-0AB0)
  - SIMATIC ET 200SP CPU 1510SP F-1 PN (6ES7510-1SJ01-0AB0)
  - SIMATIC ET 200SP CPU 1510SP F-1 PN (6ES7510-1SK03-0AB0 (< V4.2))
  - SIMATIC ET 200SP CPU 1510SP-1 PN (6ES7510-1DJ01-0AB0)
  - SIMATIC ET 200SP CPU 1510SP-1 PN (6ES7510-1DK03-0AB0 (< V4.2))
  - SIMATIC ET 200SP CPU 1512SP F-1 PN (6ES7512-1SK01-0AB0)
  - SIMATIC ET 200SP CPU 1512SP F-1 PN (6ES7512-1SM03-0AB0 (< V4.2))
  - SIMATIC ET 200SP CPU 1512SP-1 PN (6ES7512-1DK01-0AB0)
  - SIMATIC ET 200SP CPU 1512SP-1 PN (6ES7512-1DM03-0AB0 (< V4.2))
  - SIMATIC ET 200SP CPU 1514SP F-2 PN (6ES7514-2SN03-0AB0 (< V4.2))
  - SIMATIC ET 200SP CPU 1514SP-2 PN (6ES7514-2DN03-0AB0 (< V4.2))
  - SIMATIC ET 200SP CPU 1514SPT F-2 PN (6ES7514-2WN03-0AB0 (< V4.2))
  - SIMATIC ET 200SP CPU 1514SPT-2 PN (6ES7514-2VN03-0AB0 (< V4.2))
  - SIMATIC ET 200SP Open Controller CPU 1515SP PC
  - SIMATIC ET 200SP Open Controller CPU 1515SP PC2 V2 CPUs - Windows OS
  - SIMATIC ET 200SP Open Controller CPU 1515SP PC2 V3 CPUs - Industrial OS
  - SIMATIC ET 200SP Open Controller CPU 1515SP PC2 V3 CPUs - Windows OS
  - SIMATIC ET 200SP Open Controller CPU 1515SP PC3 V4 CPUs
  - SIMATIC S7-1500 CPU 1511-1 PN (6ES7511-1AK00-0AB0)
  - SIMATIC S7-1500 CPU 1511-1 PN (6ES7511-1AK01-0AB0)
  - SIMATIC S7-1500 CPU 1511-1 PN (6ES7511-1AK02-0AB0)
  - SIMATIC S7-1500 CPU 1511-1 PN (6ES7511-1AL03-0AB0 (< V4.2))
  - SIMATIC S7-1500 CPU 1511C-1 PN (6ES7511-1CK00-0AB0)
  - SIMATIC S7-1500 CPU 1511C-1 PN (6ES7511-1CK01-0AB0)
  - SIMATIC S7-1500 CPU 1511C-1 PN (6ES7511-1CL03-0AB0 (< V4.2))
  - SIMATIC S7-1500 CPU 1511F-1 PN (6ES7511-1FK01-0AB0)
  - SIMATIC S7-1500 CPU 1511F-1 PN (6ES7511-1FK02-0AB0)
  - SIMATIC S7-1500 CPU 1511F-1 PN (6ES7511-1FL03-0AB0 (< V4.2))
  - SIMATIC S7-1500 CPU 1511T-1 PN (6ES7511-1TK01-0AB0)
cves:
  - id: CVE-2026-63350
    kev_status: "false"
  - id: CVE-2026-63351
    kev_status: "false"
  - id: CVE-2026-63352
    kev_status: "false"
  - id: CVE-2026-63353
    kev_status: "false"
  - id: CVE-2026-63354
    kev_status: "false"
  - id: CVE-2026-63355
    kev_status: "false"
  - id: CVE-2026-63356
    kev_status: "false"
  - id: CVE-2026-63357
    kev_status: "false"
references:
  - https://www.cisa.gov/news-events/ics-advisories/icsa-26-295-14
  - https://cveawg.mitre.org/api/cve/CVE-2026-63350
  - https://www.siemens.com/cert/operational-guidelines-industrial-security
  - https://www.siemens.com/industrialsecurity
  - https://www.siemens.com/cert/advisories
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
    - OT Security
  immediate_actions:
    - action: Audit network perimeter and internal firewalls to ensure SIMATIC S7-1500 web server ports (80/tcp and 443/tcp) are not exposed to the internet or untrusted segments.
      owner: OT Security
      due: 24h
      evidence: Restrict the access to Port 80/tcp and 443/tcp to trusted IP address only
    - action: Review authorized user accounts and function rights, specifically verifying users holding the Read diagnostics permission.
      owner: SOC
      due: 48h
      evidence: This could allow an attacker to social engineer an authorized user who holds the function right Read diagnostics into importing a specially crafted trace file.
  mitigation_plan:
    - priority: immediate
      action: Disable the web server on affected SIMATIC systems if web-based diagnostics and tracing are not required.
      owner: IT Operations
      addresses: CVE-2026-63350, CVE-2026-63351, CVE-2026-63352, CVE-2026-63353, CVE-2026-63354, CVE-2026-63355, CVE-2026-63356, CVE-2026-63357
      evidence: Disable the webserver if not required on the affected systems.
    - priority: short_term
      action: Update affected controller firmware to version V4.2 or V9.0 or later where released by Siemens.
      owner: IT Operations
      addresses: CVE-2026-63350, CVE-2026-63351, CVE-2026-63352, CVE-2026-63353, CVE-2026-63354, CVE-2026-63355, CVE-2026-63356, CVE-2026-63357
      evidence: Update to V4.2 or later version
  gaps:
    - Exact firmware download links for several affected hardware modules remain pending or missing in the vendor advisory.
---

## Overview

Siemens ProductCERT published an advisory detailing multiple security vulnerabilities affecting the web server component of SIMATIC S7-1500 devices and related controllers (CVE-2026-63350, CVE-2026-63351, CVE-2026-63352, CVE-2026-63353, CVE-2026-63354, CVE-2026-63355, CVE-2026-63356, and CVE-2026-63357). The flaws arise from improper validation, restriction, or sanitization of executable content, visual properties, calculated signals, comment fields, visual markers, signal names, or calculated signal data contained in imported trace files or calculated signal files.

Successful exploitation requires social engineering an authorized user who holds the function right Read diagnostics into importing a specially crafted trace or signal file. When processed, attacker-controlled JavaScript can execute within the user's browser session and perform PLC operations through the web server within the scope of that user's authorization, or execute when the user interacts with affected selection menus or views resulting error messages.

## Recommendation

- Disable the web server on affected SIMATIC systems if it is not required for operational use.
- Restrict network access to Port 80/tcp and 443/tcp to trusted IP addresses only.
- Ensure only qualified personnel with necessary function rights are authorized to access the web server and upload trace files.
- Instruct operators to only import and upload trusted trace files.
- Update affected firmware branches to version V4.2 or later, or V9.0 or later, where fixes are available, and review vendor guidance for products where fixes are currently unavailable.
