---
brief_id: brief-2026-08-august-patch-tuesday
event_id: brief-2026-08-august-patch-tuesday
revision: 5
activity_at: "2026-12-21T21:31:28Z"
revision_history:
  - revision: 2
    at: "2026-12-21T19:23:00Z"
    checksum: sha256:be9155f9aed3de39c44a9d07f5d0fdc57d3100c8cfd7fba812ab35691901c6de
    summary: new product
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cpes
      - lastmod
      - references
      - summary
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-august-2026/
  - revision: 3
    at: "2026-12-21T21:31:28Z"
    checksum: sha256:a4f3a7f4affe55f43c3bfc515027a67cd1f71c4cafaea50f24f6f903d674e0e5
    summary: exploited:true
    changed_fields:
      - exploitation_evidence
      - lastmod
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 4
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:24cd75a59094f5d833921be7a2477335ac63469cb4106aa884840ae49fb921d8
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 5
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:57dc8e43edeb357ebc0a658906ab2cd7e6002b7b89a4298ee6337eb7f6e4c44f
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: August 2026 Microsoft Security Update Analysis
slug: 2026-08-august-patch-tuesday
description: Five selected Windows vulnerabilities, including CISA-listed CVE-2026-68820 and Microsoft QUIC CVE-2026-62815; remediation is component- and build-specific.
date: "2026-08-12T05:46:15Z"
lastmod: "2026-12-21T21:30:43Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-08-11T00:00:00Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_10_1809:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_1809:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_10_21h2:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_10_21h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_10_21h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_21h2:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_11_25h2:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_11_25h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_25h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_11_26h1:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_11_26h1:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_26h1:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_server_2012:-:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2012:r2:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2025:*:*:*:*:*:*:*:*
tags:
  - vulnerability-management
  - patch-tuesday
  - windows
  - privilege-escalation
vendors:
  - Microsoft
products:
  - Microsoft QUIC
  - Windows
  - Windows Ancillary Function Driver for WinSock
  - Windows Container Isolation FS Filter Driver
  - Windows Kernel
  - Windows User Profile Service
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: CVE-2026-68820 is an Important elevation of privilege vulnerability affecting the Windows Ancillary Function Driver for WinSock and has a CVSS score of 7.0.
    confidence_band: high
cves:
  - id: CVE-2026-68820
    cvss: 7
    epss: 0.08567
    kev: true
    kev_status: "true"
  - id: CVE-2026-62832
    cvss: 7.8
    epss: 0.03375
    kev_status: "false"
  - id: CVE-2026-62737
    cvss: 7.8
    epss: 0.03514
    kev_status: "false"
  - id: CVE-2026-72971
    cvss: 5.5
    epss: 0.00475
    kev_status: "false"
  - id: CVE-2026-62815
    cvss: 9.8
    epss: 0.01238
    kev_status: "false"
references:
  - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-august-2026/
  - https://www.cve.org/CVERecord?id=CVE-2026-68820
  - https://www.cve.org/CVERecord?id=CVE-2026-62832
  - https://www.cve.org/CVERecord?id=CVE-2026-62737
  - https://www.cve.org/CVERecord?id=CVE-2026-72971
  - https://www.cve.org/CVERecord?id=CVE-2026-62815
action_plan:
  hunt_leads:
    - lead: On hosts confirmed affected by the WinSock privilege-escalation issue, review collected endpoint process and security-context records for unexpected SYSTEM-level activity and correlate with approved administration. This broad privilege-change triage cannot identify CVE-2026-68820 by itself.
      technique_id: T1068
      data_needed:
        - Endpoint process and security-context telemetry, if collected
        - Affected Windows build and approved administrative change records
      disposition: close_gap_first
      evidence: The Microsoft CNA describes local privilege elevation in the WinSock driver; CISA records CVE-2026-68820 as exploited.
updates:
  - at: "2026-08-22T01:14:19Z"
    level: L1
    summary: new product
    sources:
      - crowdstrike
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-august-2026/
  - at: "2026-08-22T07:14:26Z"
    level: L1
    summary: new product
    sources:
      - crowdstrike
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-august-2026/
  - at: "2026-12-21T21:30:43Z"
    level: L3
    summary: exploited:true
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

This selected advisory covers five Windows vulnerabilities addressed by Microsoft's August2026 security updates; it does not claim complete release-wide coverage. The most significant threat is CVE-2026-68820, which CISA lists as known exploited,, a use-after-free vulnerability in the Windows Ancillary Function Driver for WinSock that permits local attackers to escalate privileges to SYSTEM. Defenders should prioritize patching this vulnerability due to documented in-the-wild exploitation.

The selected scope also includes two elevation of privilege flaws (CVE-2026-62832 and CVE-2026-62737) and a tampering vulnerability in the Windows Container Isolation FS Filter Driver (CVE-2026-72971). A critical RCE vulnerability in the Microsoft QUIC protocol (CVE-2026-62815) also requires immediate attention, as it allows unauthenticated attackers to execute code via crafted network packets with a high CVSS score of 9.8.

## Impact

Successful exploitation of the identified vulnerabilities, particularly CVE-2026-68820 and CVE-2026-62815, could lead to complete system compromise, unauthorized data access, and privilege escalation to SYSTEM. The widespread nature of the affected components, including Windows system services and the QUIC transport protocol, poses a significant risk to enterprise environments. Patching is critical to prevent attackers from leveraging these flaws for persistent access or lateral movement within the network.

## Recommendation

* Prioritize the deployment of August 2026 security updates across all Windows assets to remediate the CISA-listed known-exploited CVE-2026-68820 and the critical RCE CVE-2026-62815.
* Apply security patches for CVE-2026-62832 and CVE-2026-62737 on systems where local attack vectors are a primary concern, such as multi-user workstations and servers.
* Audit container environments for the presence of the Windows Container Isolation FS Filter Driver to assess potential exposure to CVE-2026-72971.
* Deploy monitoring for anomalous privilege escalation attempts on high-value hosts to identify potential exploitation of elevation of privilege vulnerabilities like CVE-2026-68820.
