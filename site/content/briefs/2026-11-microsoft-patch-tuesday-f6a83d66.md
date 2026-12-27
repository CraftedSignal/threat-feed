---
brief_id: brief-2026-11-11-microsoft-patch-tuesday-f6a83d66
event_id: brief-2026-11-11-microsoft-patch-tuesday-f6a83d66
revision: 6
activity_at: "2026-11-14T08:15:29Z"
revision_history:
  - revision: 2
    at: "2026-11-12T09:06:49Z"
    checksum: sha256:32ead4aea1a0b584a25982b1e8f9fa1eb50e867e8ff0f7a5885cba361dda74b3
    summary: new product
    changed_fields:
      - affected_products
      - lastmod
      - priority_score
      - priority_signals
      - updates
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-november-2026/
  - revision: 3
    at: "2026-11-13T04:44:51Z"
    checksum: sha256:e53d2f3ae2ea93629be5436b6c5093d346cd28fb5c8088a4a5341361399afb9f
    summary: KEV CVE-2026-124194
    changed_fields:
      - exploitation_evidence
      - lastmod
      - priority_score
      - priority_signals
      - updates
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-november-2026/
  - revision: 4
    at: "2026-11-14T08:15:29Z"
    checksum: sha256:c2f8a88757f5fc47341e290b7415cd913a2c285f44a63143ce14d821e7dee9bf
    summary: new product
    changed_fields:
      - affected_products
      - cves
      - lastmod
      - updates
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-november-2026/
  - revision: 5
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:3e7edfd8c8524acf4aae03e55fbef6aa2c012c3c64a3188af9d9f360989c53c2
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 6
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:c592679e545ee220ddc0d451ea689f6ca5ee088775412684e8ecad58c5e555da
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Microsoft: November 2026 Patch Tuesday Security Updates'
slug: 2026-11-microsoft-patch-tuesday-f6a83d66
description: Microsoft released 1,252 patches for November 2026, including 68 critical vulnerabilities and one actively exploited zero-day (CVE-2026-124194) involving silent NTLMv2 credential harvesting in Outlook.
date: "2026-11-11T01:38:42Z"
lastmod: "2026-11-14T08:14:56Z"
type: threat
claim_state: <nil>
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-11-11T01:38:42Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Data points verified against provided CrowdStrike analysis.
cpes:
  - cpe:2.3:a:microsoft:365_apps:-:*:*:*:enterprise:*:*:*
  - cpe:2.3:a:microsoft:office_2021:-:*:*:*:ltsc:-:*:*
  - cpe:2.3:a:microsoft:office_2024:-:*:*:*:ltsc:-:*:*
vendors:
  - Microsoft
products:
  - Active Directory Domain Services
  - Hyper-V
  - Outlook
  - Print Spooler
  - Server Message Block
  - Windows
  - Windows Hyper-V
  - Windows Message Queuing
  - Word
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1204.002
    technique_name: Malicious File
    evidence: Exploitation requires the victim to open a malicious file delivered via email or another channel.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1557.001
    technique_name: LLMNR/NBT-NS Poisoning and SMB Relay
    evidence: A specially crafted message file can cause Outlook to connect to an attacker-controlled network location without displaying the usual external-content warning, disclosing the victim's NTLMv2 hash.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: CVE-2026-113753, CVE-2026-113856, and CVE-2026-113860 all enable elevation of privilege within the hypervisor boundary.
    confidence_band: high
cves:
  - id: CVE-2026-116928
    cvss: 9.8
    epss: 0.08959
    kev_status: "false"
  - id: CVE-2026-124194
    cvss: 6.5
    epss: 0.27802
    kev: true
    kev_status: "true"
  - id: CVE-2026-113753
    kev_status: unknown
  - id: CVE-2026-113856
    kev_status: unknown
  - id: CVE-2026-113860
    kev_status: unknown
  - id: CVE-2026-112967
    kev_status: unknown
references:
  - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-november-2026/
rules:
  - title: Detect Outbound NTLM Authentication from Outlook
    description: Detects unusual network connections originating from Outlook potentially related to credential disclosure attempts
    platform: sigma
    severity: medium
    tactics:
      - credential_access
    techniques:
      - T1557.001
    data_sources:
      - network_connection
      - windows
rules_count: 1
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Deploy November 2026 Microsoft security patches across all systems
      owner: IT Operations
      due: 24h
      evidence: Microsoft monthly release addresses 1,252 CVEs including 68 critical vulnerabilities.
  hunt_leads:
    - lead: Identify systems with MSMQ, SMB, or LDAP services exposed to the network
      technique_id: T1190
      data_needed:
        - Network listener logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The unauthenticated network-reachable RCE cluster spans 14 CVEs this month.
  mitigation_plan:
    - priority: immediate
      action: Apply security patches for CVE-2026-124194 and related Critical RCEs
      owner: IT Operations
      addresses: CVE-2026-124194, CVE-2026-112967, CVE-2026-116928
      evidence: Confirmed active exploitation for CVE-2026-124194.
updates:
  - at: "2026-11-11T07:21:24Z"
    level: L3
    summary: exploited:true
    sources:
      - crowdstrike
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-november-2026/
  - at: "2026-11-12T09:06:07Z"
    level: L1
    summary: new product
    sources:
      - crowdstrike
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-november-2026/
  - at: "2026-11-13T04:44:07Z"
    level: L3
    summary: KEV CVE-2026-124194
    sources:
      - crowdstrike
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-november-2026/
  - at: "2026-11-14T08:14:56Z"
    level: L1
    summary: new product
    sources:
      - crowdstrike
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-november-2026/
---

## Overview

The November 2026 security release addresses 1,252 vulnerabilities, with a specific focus on remote code execution (RCE) in identity services (LDAP, AD DS) and preview-pane triggered vulnerabilities in Microsoft Office. A notable zero-day, CVE-2026-124194, is actively exploited in the wild, allowing unprompted NTLMv2 hash disclosure. Critical RCE vulnerabilities (CVE-2026-112967, CVE-2026-116928) present significant risk to Windows network services.

## Impact

Successful exploitation of CVE-2026-124194 allows attackers to capture NTLMv2 hashes for relay or offline cracking. RCE vulnerabilities in LDAP and AD DS provide paths to domain-wide compromise, while privilege escalation flaws in Hyper-V affect both server infrastructure and workstations utilizing Virtualization-Based Security (VBS).

## Recommendation

- Patch all Windows and Office environments immediately, prioritizing systems running AD DS, LDAP, and Hyper-V components.
- Review and implement policies to restrict outbound NTLM traffic at the perimeter to mitigate the impact of hash-leak vulnerabilities.
- Monitor for unexpected network connections initiated by Outlook or office applications to external IP addresses.
