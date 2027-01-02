---
brief_id: brief-2026-12-11-citrix-netscaler-rce
event_id: brief-2026-12-11-citrix-netscaler-rce
revision: 2
activity_at: "2026-12-11T00:44:09Z"
revision_history:
  - revision: 2
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:d2c15c3d57b0f40a01719b81412ece914ae65ed8dcea79690fd17827577d37ad
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Citrix NetScaler SVM: Authentication bypass (CVE-2026-141110)'
slug: 2026-12-citrix-netscaler-rce
description: An authentication bypass vulnerability (CVE-2026-141110) affects the NetScaler SVM management virtual machine on an SDX appliance, allowing unauthenticated attackers with network reachability to bypass authentication and access restricted resources.
date: "2026-12-11T00:44:09Z"
lastmod: "2027-01-02T08:45:32Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Checked against vendor advisory and public analysis text.
cpes:
  - cpe:2.3:a:citrix:netscaler_svm:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=E4E76893-8C42-5861-919A-3EAE06394DE6&utm_source=rss&utm_medium=rss
tags:
  - cve
  - rce
  - networking
  - vulnerability
  - authentication-bypass
  - netscaler
  - sdx
  - cve-2026-141110
vendors:
  - Citrix
products:
  - NetScaler ADC (before 14.1-73.64, before 13.1-64.43, before 14.1-73.64 FIPS, before 13.1-37.296 FIPS and NDcPP)
  - NetScaler Gateway (before 14.1-73.64, before 13.1-64.43)
  - NetScaler SVM
  - NetScaler SVM (before 14.1-73.64, before 13.1-64.43)
  - Secure Private Access Hybrid deployments
product_versions:
  - product: NetScaler SVM
    range: < 14.1-73.64, < 13.1-64.43
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An unauthenticated attacker can bypass authentication controls to access restricted resources on the appliance.
    confidence_band: high
cves:
  - id: CVE-2026-141110
    epss: 0.08817
    kev_status: "false"
  - id: CVE-2026-141111
    kev_status: "false"
  - id: CVE-2026-141112
    kev_status: "false"
  - id: CVE-2026-141113
    kev_status: "false"
  - id: CVE-2026-141114
    kev_status: "false"
  - id: CVE-2026-141115
    kev_status: "false"
  - id: CVE-2026-141116
    kev_status: "false"
  - id: CVE-2026-141117
    kev_status: "false"
references:
  - https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-citrix-netscaler-adc-gateway-and-svm-could-allow-for-remote-code-execution_2026-154
  - https://sploitus.com/exploit?id=E4E76893-8C42-5861-919A-3EAE06394DE6&utm_source=rss&utm_medium=rss
  - https://hol.org/blog/cve-2026-141110-netscaler-svm-auth-bypass
  - https://support.citrix.com/external/article/CTX697390/ctx697390-citrix-netscaler-adc-citrix-n.html
  - https://support.citrix.com/external/article/CTX697402/ctx697402-netscaler-console-security-bu.html
  - https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-citrix-netscaler-adc-and-gateway_2026-154
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all Citrix NetScaler ADC, Gateway, and SVM instances to identify versions requiring upgrade.
      owner: IT Operations
      due: 24h
      evidence: Systems Affected list
    - action: Restrict network access to NetScaler SVM management interfaces and Gateway ports to known, secure segments.
      owner: SOC
      due: 24h
      evidence: 'Pre-condition: Access to Citrix NetScaler SVM Management IP'
    - action: Upgrade NetScaler SVM to 14.1-73.64 or later, or 13.1-64.43 or later (or applicable FIPS builds 14.1-73.64 FIPS and 13.1-37.296).
      owner: IT Operations
      due: 24h
      evidence: The affected SVM is addressed by upgrading to 14.1-73.64 or later, or 13.1-64.43 or later.
  hunt_leads:
    - lead: Hunt for unauthorized access attempts or management sessions originating from untrusted networks toward NetScaler SVM management IPs.
      technique_id: T1190
      data_needed:
        - SVM management interface access logs
        - Firewall connection logs to SVM management IP
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An unauthenticated user who can reach the SVM management IP can bypass authentication and access restricted resources.
  mitigation_plan:
    - priority: immediate
      action: Upgrade affected Citrix NetScaler products to version 14.1-73.64 or 13.1-64.43, as applicable to the deployment branch.
      owner: IT Operations
      addresses: CVE-2026-141110, CVE-2026-141111, CVE-2026-141112, CVE-2026-141113, CVE-2026-141114, CVE-2026-141115, CVE-2026-141116, CVE-2026-141117
      evidence: MS-ISAC Systems Affected
    - priority: immediate
      action: Upgrade NetScaler SVM to 14.1-73.64 or later, or 13.1-64.43 or later.
      owner: IT Operations
      addresses: CVE-2026-141110
      evidence: Upgrade the SVM to 14.1-73.64 or later or 13.1-64.43 or later.
  gaps:
    - Network reachability inventory for all SVM management interfaces.
updates:
  - at: "2027-01-02T08:45:32Z"
    level: L2
    summary: added coverage for NetScaler SVM (< 14.1-73.64, < 13.1-64.43)
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=E4E76893-8C42-5861-919A-3EAE06394DE6&utm_source=rss&utm_medium=rss
---

## Overview

CVE-2026-141110 is an authentication bypass vulnerability affecting the SVM management virtual machine on Citrix NetScaler SDX appliances. An unauthenticated user with network reachability to the SVM management IP can bypass authentication and access restricted resources. The SVM management virtual machine is separate from the ADC instances it manages, meaning upgrading those instances does not update the SVM. NetScaler 13.0 and earlier are end of life and have no fixed build. A public proof-of-concept exploit has been published on Sploitus, elevating risk for unpatched systems.

## Impact

Unauthenticated attackers able to reach the SVM management IP can bypass authentication and gain access to restricted resources on the SVM management virtual machine. The post reports no known exploitation at the time of the advisories.

## Recommendation

- Upgrade NetScaler SVM to version 14.1-73.64 or later, or 13.1-64.43 or later.
- For FIPS builds, upgrade to 14.1-73.64 FIPS, or 13.1-37.296 for 13.1-FIPS and 13.1-NDcPP.
- Review and restrict network reachability to the SVM management IP to trusted administrative networks only.
- Check and upgrade ADC instances, SVMs, and NetScaler Console separately, ensuring NetScaler Console is upgraded to 14.1-74.36 or later.
