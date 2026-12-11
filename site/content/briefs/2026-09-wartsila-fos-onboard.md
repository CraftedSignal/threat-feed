---
brief_id: brief-2026-09-wartsila-fos-onboard
event_id: brief-2026-09-wartsila-fos-onboard
revision: 2
activity_at: "2026-12-10T01:23:58Z"
revision_history:
  - revision: 2
    at: "2026-12-10T01:23:58Z"
    checksum: sha256:619388b9e7d20dc7e6f907d523c19fb6f3528ed59238e558a2cebb7040b671b5
    summary: added coverage for Navi-Planner 5 (NPL5) (5.08) +3 products
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cves
      - exploitation_evidence
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - summary
      - title
      - ttps
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-81855
title: Wärtsilä FOS-Onboard hardcoded cryptographic key (CVE-2026-81855)
slug: 2026-09-wartsila-fos-onboard
description: A hardcoded cryptographic client authentication key exists in the robot testing framework component of Wärtsilä FOS-Onboard, potentially allowing unauthorized access.
date: "2026-09-15T16:31:51Z"
lastmod: "2026-12-10T01:22:35Z"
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
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - ics
  - transportation
  - patch-management
  - cve-2026-78225
  - cve-2026-81855
vendors:
  - Wärtsilä
products:
  - FOS-Onboard
  - IoT Gateway (App Server)
  - MFD4000/MNS35
  - Navi-Planner 5 (NPL5)
  - Smartlog Desktop
product_versions:
  - product: FOS-Onboard
    range: 5.07.0923.01
  - product: IoT Gateway (App Server)
    range: "5.07"
  - product: MFD4000/MNS35
    range: "5.07"
  - product: Navi-Planner 5 (NPL5)
    range: "5.08"
  - product: Smartlog Desktop
    range: "5.08"
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Successful exploitation of these vulnerabilities could allow an attacker to deliver an unauthorized update, execute code, or extract credentials to allow the attacker to impersonate a privileged client.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1552.001
    technique_name: Credentials In Files
    evidence: Successful exploitation of these vulnerabilities could allow an attacker to ... extract credentials to allow the attacker to impersonate a privileged client.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552.001
    technique_name: Credentials In Files
    evidence: A hardcoded cryptographic client authentication key vulnerability exists in the robot testing framework component of Wärtsilä FOS-Onboard.
    confidence_band: high
cves:
  - id: CVE-2026-81855
    cvss: 8.3
    epss: 0.00485
    kev_status: "false"
  - id: CVE-2026-78225
    kev_status: unknown
references:
  - https://www.cisa.gov/news-events/ics-advisories/icsa-26-258-02
  - https://www.cve.org/CVERecord?id=CVE-2026-78225
  - https://www.cve.org/CVERecord?id=CVE-2026-81855
  - https://nvd.nist.gov/vuln/detail/CVE-2026-81855
  - https://cveawg.mitre.org/api/cve/CVE-2026-81855
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - OT Security
    - Fleet IT Security
    - Operations Team
  immediate_actions:
    - action: Contact Wärtsilä to obtain the security patch for FOS-Onboard 5.07.0923.01.
      owner: OT Security
      due: 24h
      evidence: Mitigation section of the advisory.
    - action: Contact Wärtsilä Customer Support via voyage.support@wartsila.com to verify and obtain the applicable corrective updates for existing NPL5, Smartlog Desktop, IoT Gateway, and MFD4000/MNS35 deployments.
      owner: Fleet IT Security
      evidence: Corrective software is distributed through Wärtsilä Customer Support.
  hunt_leads:
    - lead: Search for static credential strings or cryptographic key patterns within application binary files or configuration files located in the Wärtsilä FOS-Onboard robot testing framework installation directory.
      technique_id: T1552.001
      data_needed:
        - File system scan
        - File integrity monitoring logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A hardcoded cryptographic client authentication key vulnerability exists in the robot testing framework component of Wärtsilä FOS-Onboard.
  mitigation_plan:
    - priority: immediate
      action: Isolate FOS-Onboard network segments from internet and business office networks.
      owner: IT Operations
      addresses: CVE-2026-78225, CVE-2026-81855
      evidence: Recommended practices section of the advisory.
    - priority: immediate
      action: Verify and enforce strict network segmentation, ensuring onboard systems are not reachable from untrusted networks and restricting administrative access to authorized hosts only.
      owner: Network Engineering
      evidence: Wärtsilä recommends verifying appropriate network segmentation and applying the relevant corrective update.
updates:
  - at: "2026-12-10T01:22:35Z"
    level: L2
    summary: added coverage for Navi-Planner 5 (NPL5) (5.08) +3 products
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-81855
---

## Overview

A hardcoded cryptographic client authentication key vulnerability (CVE-2026-81855) exists in the robot testing framework component of Wärtsilä FOS-Onboard. Wärtsilä has confirmed that the key originated in its testing environment and has provided corrective updates for affected software. The vulnerability is accessible only via network access, such as from a protected onboard or bridge network, and is not directly exposed to the public internet.

## Impact

Successful exploitation could allow an unauthorized party to impersonate legitimate clients or bypass security controls on the affected fleet operations systems. Wärtsilä has assessed that this vulnerability does not create additional exposure beyond the identified component.

## Recommendation

* Organizations should contact Wärtsilä Customer Support at voyage.support@wartsila.com to obtain the required corrective software and deployment guidance specific to their environment.
* For Navi-Planner 5 (NPL5) or Smartlog Desktop using version 5.08, upgrade to version 5.08.4059.01 or later.
* For IoT Gateway (App Server) and MFD4000/MNS35 using version 5.07, upgrade to version 5.07.0976.01 or later.
* Ensure robust network segmentation is maintained, restricting access to onboard systems to trusted, authorized devices until patches are applied.
