---
brief_id: brief-2026-12-10-sungrow-logger-vulnerabilities
event_id: brief-2026-12-10-sungrow-logger-vulnerabilities
revision: 1
activity_at: "2026-12-10T19:32:27Z"
title: 'Sungrow Logger1000A: Multiple security vulnerabilities (CVE-2026-125935, CVE-2026-125936, CVE-2026-125937, CVE-2026-125938)'
slug: 2026-12-sungrow-logger-vulnerabilities
description: Sungrow Logger1000A devices are affected by multiple vulnerabilities including hard-coded credentials, weak password generation, and insecure firmware updates that can lead to unauthorized access and arbitrary code execution.
date: "2026-12-10T19:32:27Z"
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
  validation_status: Content verified against CISA advisory ICSA-26-344-04
vendors:
  - Sungrow
products:
  - Logger1000A (< LOGGER-SV300.001.00.P065B002)
cves:
  - id: CVE-2026-125935
    kev_status: "false"
  - id: CVE-2026-125936
    kev_status: "false"
  - id: CVE-2026-125937
    kev_status: "false"
  - id: CVE-2026-125938
    kev_status: "false"
references:
  - https://www.cisa.gov/news-events/ics-advisories/icsa-26-344-04
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Patch Sungrow Logger1000A devices to firmware version LOGGER-SV300.001.00.P065B002 or later
      owner: IT Operations
      due: 48h
      evidence: Remediation section for all cited CVEs in CISA ICSA-26-344-04
  hunt_leads:
    - lead: Identify management interface access logs showing successful authentication using common administrative accounts or unexpected password recovery requests
      data_needed:
        - Device management interface authentication logs
        - Password recovery activity logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Vulnerability descriptions for CVE-2026-125935, CVE-2026-125936, and CVE-2026-125938
  mitigation_plan:
    - priority: immediate
      action: Isolate device management interfaces from public network exposure
      owner: IT Operations
      addresses: All cited CVEs
      evidence: CISA Recommended Practices section in ICSA-26-344-04
---

## Overview
CISA has identified multiple vulnerabilities in the Sungrow Logger1000A device used within energy sector industrial control systems. These issues allow for unauthorized access, privilege escalation, and arbitrary code execution. No public exploitation of these vulnerabilities has been reported as of December 10, 2026.

## Vulnerabilities
- **CVE-2026-125935 (Hard-coded Credentials):** Attackers with access to management interfaces can use publicly known credentials to authenticate to the device.
- **CVE-2026-125936 (Weak Rotating Password Scheme):** The device uses a predictable password-generation mechanism for privileged service accounts, allowing attackers to derive valid credentials.
- **CVE-2026-125937 (Unauthenticated Firmware Updates):** Authenticated attackers may be able to install malicious firmware packages, resulting in elevated arbitrary code execution.
- **CVE-2026-125938 (Password Reset):** The password recovery mechanism uses hard-coded cryptographic material and predictable inputs, enabling attackers to generate valid reset credentials.

## Recommendation
- **Immediate Action:** Upgrade all Sungrow Logger1000A devices to firmware version LOGGER-SV300.001.00.P065B002 or later.
- **Network Defense:** Isolate control system networks and remote devices behind firewalls and ensure they are not directly accessible from the internet.
- **Remote Access:** Use secure methods such as VPNs for required remote access, ensuring VPN infrastructure is updated and hardened.
