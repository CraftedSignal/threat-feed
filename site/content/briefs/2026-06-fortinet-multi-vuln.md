---
brief_id: brief-2026-06-fortinet-multi-vuln
event_id: brief-2026-06-fortinet-multi-vuln
revision: 3
activity_at: "2027-01-02T07:37:39Z"
revision_history:
  - revision: 2
    at: "2027-01-02T07:37:39Z"
    checksum: sha256:d6908ed9ee1ad091ae893ac281fa61d94ef4dc0be7315961741dbe8274eb75af
    summary: exploited:true; KEV CVE-2026-25089
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cpes
      - cves
      - exploitation_evidence
      - has_poc
      - iocs
      - lastmod
      - poc_references
      - priority_score
      - priority_signals
      - qa_status
      - references
      - rules
      - source_assessment
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-ASHRAFZARYOUH-CVE-2026-25089&utm_source=rss&utm_medium=rss
  - revision: 3
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:836d0e78fb5d960748ff037bbe2893c6670867bb41cd88ffae75afa8c93bd0bb
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Fortinet FortiSandbox: OS Command Injection (CVE-2026-25089)'
slug: 2026-06-fortinet-multi-vuln
description: CVE-2026-25089 is a critical OS command injection vulnerability in Fortinet FortiSandbox allowing unauthenticated remote code execution via specially crafted HTTP requests.
date: "2026-06-14T09:12:27Z"
lastmod: "2027-01-02T07:35:47Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2027-01-02T06:55:18Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Checked against CVE primary advisory and vendor specifications.
cpes:
  - cpe:2.3:a:fortinet:fortiportal:*:*:*:*:*:*:*:*
  - cpe:2.3:a:fortinet:fortiproxy:*:*:*:*:*:*:*:*
  - cpe:2.3:a:fortinet:fortisandbox:*:*:*:*:*:*:*:*
  - cpe:2.3:a:fortinet:fortisandbox_cloud:*:*:*:*:*:*:*:*
  - cpe:2.3:a:fortinet:fortisandbox_paas:*:*:*:*:*:*:*:*
  - cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-ASHRAFZARYOUH-CVE-2026-25089&utm_source=rss&utm_medium=rss
tags:
  - remote-code-execution
  - data-exfiltration
  - vulnerability
  - fortinet
  - network-appliance
  - rce
  - command-injection
  - fortisandbox
vendors:
  - Fortinet
products:
  - FortiOS (versions 7.2.x antérieures à 7.2.11)
  - FortiOS (versions 7.4.x antérieures à 7.4.8)
  - FortiOS (versions 7.6.x antérieures à 7.6.3)
  - FortiPortal (versions 7.4.x antérieures à 7.4.8)
  - FortiPortal (versions antérieures à 7.2.9)
  - FortiProxy (versions 7.2.x antérieures à 7.2.15)
  - FortiProxy (versions 7.4.x antérieures à 7.4.11)
  - FortiProxy (versions 7.6.x antérieures à 7.6.4)
  - FortiSandbox
  - FortiSandbox (versions 4.4.x antérieures à 4.4.9)
  - FortiSandbox (versions 5.0.x antérieures à 5.0.6)
  - FortiSandbox 4.4.0
  - FortiSandbox 5.0.0
  - FortiSandbox Cloud
  - FortiSandbox Cloud (versions 5.0.4 et 5.0.5 antérieures à 5.0.6)
  - FortiSandbox Cloud 5.0.4
  - FortiSandbox PaaS
  - FortiSandbox PaaS (versions 5.0.4 et 5.0.5 antérieures à 5.0.6)
  - FortiSandbox PaaS 5.0.4
product_versions:
  - product: FortiSandbox
    range: 4.2.1-4.2.8
  - product: FortiSandbox
    range: 4.4.0-4.4.8
  - product: FortiSandbox
    range: 5.0.0-5.0.5
  - product: FortiSandbox 4.4.0
    range: through 4.4.8
  - product: FortiSandbox 5.0.0
    range: through 5.0.5
  - product: FortiSandbox Cloud
    range: 5.0.4-5.0.5
  - product: FortiSandbox Cloud 5.0.4
    range: through 5.0.5
  - product: FortiSandbox PaaS
    range: 5.0.4-5.0.5
  - product: FortiSandbox PaaS 5.0.4
    range: through 5.0.5
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An unauthenticated remote attacker can exploit this flaw by sending specially crafted HTTP requests, resulting in arbitrary command execution on the underlying operating system.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1210
    technique_name: Exploitation of Remote Services
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1083
    technique_name: File and Directory Discovery
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1537
    technique_name: Transfer Data to Cloud Account
cves:
  - id: CVE-2025-67862
    cvss: 6.7
    epss: 0.00012
    kev_status: unknown
  - id: CVE-2026-25089
    cvss: 9.8
    epss: 0.7667
    kev: true
    kev_status: "true"
  - id: CVE-2026-49938
    cvss: 6.5
    epss: 0.00032
    kev_status: unknown
references:
  - https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0725/
  - https://www.fortiguard.com/psirt/FG-IR-26-140
  - https://www.fortiguard.com/psirt/FG-IR-26-141
  - https://www.fortiguard.com/psirt/FG-IR-26-143
  - https://www.cve.org/CVERecord?id=CVE-2025-67862
  - https://www.cve.org/CVERecord?id=CVE-2026-25089
  - https://www.cve.org/CVERecord?id=CVE-2026-49938
  - https://ccb.belgium.be/advisories/warning-fortinet-addresses-critical-command-injection-vulnerability-fortisandbox-patch
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-ASHRAFZARYOUH-CVE-2026-25089&utm_source=rss&utm_medium=rss
  - https://cveawg.mitre.org/api/cve/CVE-2026-25089
iocs:
  - type: url
    value: https://www.fortiguard.com/psirt/FG-IR-26-140
  - type: url
    value: https://www.fortiguard.com/psirt/FG-IR-26-141
  - type: url
    value: https://www.fortiguard.com/psirt/FG-IR-26-143
  - type: url
    value: https://www.cve.org/CVERecord?id=CVE-2025-67862
  - type: url
    value: https://www.cve.org/CVERecord?id=CVE-2026-25089
  - type: url
    value: https://www.cve.org/CVERecord?id=CVE-2026-49938
ioc_counts:
  url: 6
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Upgrade FortiSandbox to version 5.0.6 or 4.4.9, or FortiSandbox Cloud and PaaS to 5.0.6.
      owner: IT Operations
      due: 24h
      evidence: CVE-2026-25089 fixed version specifications from primary advisory.
    - action: Restrict management interface exposure and enforce VPN-only administrative access.
      owner: SOC
      due: 24h
      evidence: Source mitigation guidelines for CVE-2026-25089.
  enrichment_needed:
    - item: CVE-2026-25089 exploit payload signatures
      owner: CTI
      reason: To build precise web application firewall and proxy rules.
      evidence: Public exploit availability on Sploitus.
  hunt_leads:
    - lead: Hunt for unexpected HTTP requests and anomalous process spawning on FortiSandbox management interfaces.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - Process execution logs
        - Network connection logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Monitor for unexpected HTTP requests, suspicious command execution, unusual outbound connections, and reverse shell activity.
  mitigation_plan:
    - priority: immediate
      action: Upgrade FortiSandbox to 5.0.6 or 4.4.9, and FortiSandbox Cloud/PaaS to 5.0.6.
      owner: IT Operations
      addresses: CVE-2026-25089
      evidence: Primary vendor remediation guidance.
  gaps:
    - Lack of specific Snort or Sigma detection rules provided in the initial advisory.
updates:
  - at: "2026-06-14T09:45:05Z"
    level: L2
    summary: poc_available
    sources:
      - ccb-belgium
  - at: "2027-01-02T07:35:47Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-25089
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-ASHRAFZARYOUH-CVE-2026-25089&utm_source=rss&utm_medium=rss
---

## Overview

CVE-2026-25089 is a critical OS command injection vulnerability (CWE-78) affecting multiple Fortinet FortiSandbox deployments, including FortiSandbox, FortiSandbox Cloud, and FortiSandbox PaaS. An unauthenticated remote attacker can exploit this flaw by sending specially crafted HTTP requests, leading to arbitrary command execution on the underlying operating system.

## Attack Chain

- Attacker sends a crafted HTTP request targeting a vulnerable FortiSandbox endpoint.
- The request triggers an OS command injection vulnerability due to improper neutralization of special elements.
- Execution of unauthorized commands on the underlying operating system achieves remote code execution.
- Complete appliance compromise allows the attacker to obtain remote shell access and access sensitive analysis data.
- Attacker establishes persistence mechanisms and pivots into internal environments.

## Impact

Successful exploitation can lead to complete appliance compromise, remote code execution, unauthorized access to sensitive analysis data, establishment of persistence mechanisms, and pivoting into internal enterprise environments.

## Recommendation

- Upgrade FortiSandbox to version 5.0.6, 4.4.9, or 5.2.0 and above depending on the active deployment branch.
- Upgrade FortiSandbox Cloud and FortiSandbox PaaS to version 5.0.6 or 5.2.0 and above where applicable.
- Restrict management interface exposure and limit access using access control lists (ACLs).
- Enforce VPN-only administration and segment management networks.
