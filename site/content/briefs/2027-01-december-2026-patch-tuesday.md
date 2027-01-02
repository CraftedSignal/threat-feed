---
brief_id: brief-2027-01-02-december-2026-patch-tuesday
event_id: brief-2027-01-02-december-2026-patch-tuesday
revision: 5
activity_at: "2027-01-02T08:37:48Z"
revision_history:
  - revision: 2
    at: "2027-01-02T06:01:25Z"
    checksum: sha256:db367a07798a9959a7e0287ded935a58f3439fa3cbcd3880e05ca63f7dca1e74
    summary: exploited:true; KEV CVE-2026-139934; KEV CVE-2026-142748; KEV CVE-2026-145693
    changed_fields:
      - cves
      - exploitation_evidence
      - lastmod
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 3
    at: "2027-01-02T06:47:53Z"
    checksum: sha256:4b91d9d957116c5fc5420587fb666b1f69f63fc2b7583a92d7c66ae2063fcc0a
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2027-01-02T08:37:48Z"
    checksum: sha256:684e66e91967e37a9e385b1533df94d9222dec5d74d6c7af08c3e8128dd723e4
    summary: added coverage for Windows +33 products
    changed_fields:
      - action_plan
      - affected_products
      - cpes
      - cves
      - lastmod
      - priority_signals
      - tags
      - updates
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/
  - revision: 5
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:306b9648493daaa9175eb1a3132710c81dc79c233d98827da52f57df2e868b59
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Microsoft Security Updates: December 2026 Patch Tuesday Analysis'
slug: 2027-01-december-2026-patch-tuesday
description: Microsoft's December 2026 security updates address 1,314 vulnerabilities, including 105 critical issues and four zero-days, with active exploitation confirmed for Azure API Management (CVE-2026-139934) and Microsoft Exchange Server (CVE-2026-145693).
date: "2027-01-02T04:56:46Z"
lastmod: "2027-01-02T08:36:57Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-04T00:00:00Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Checked against CrowdStrike blog post and primary CVE data.
cpes:
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_10:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_11:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_12:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_13:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_14:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_15:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_16:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_17:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_18:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_19:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_10:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_11:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_12:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_13:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_14:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_15:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_1:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_2:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_3:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server_subscription_edition:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_10_1809:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_1809:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_10_21h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_10_21h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_11_25h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_25h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_11_26h1:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_26h1:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_11_26h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_26h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_server_2025:*:*:*:*:*:*:x64:*
has_poc: true
tags:
  - patch-tuesday
  - zero-day
  - remote-code-execution
  - elevation-of-privilege
  - vulnerability
  - active-exploitation
  - microsoft
vendors:
  - Microsoft
products:
  - .NET Framework
  - Azure API Management
  - Exchange Server
  - Intune VPN Gateway
  - Kerberos
  - Local Security Authority
  - Microsoft Entra Connect
  - Microsoft Quick UDP Internet Connections
  - Office
  - Outlook
  - PowerPoint
  - SharePoint
  - Visio
  - Windows
  - Windows 10 Version 1607
  - Windows 10 Version 1607 (10.0.14393.0-< 10.0.14393.9782)
  - Windows 10 Version 1809
  - Windows 10 Version 1809 (10.0.17763.0-< 10.0.17763.9623)
  - Windows 10 Version 21H2
  - Windows 10 Version 21H2 (10.0.19044.0-< 10.0.19044.7940)
  - Windows 10 Version 22H2
  - Windows 10 Version 22H2 (10.0.19045.0-< 10.0.19045.7940)
  - Windows 11 Version 24H2
  - Windows 11 Version 24H2 (10.0.26100.0-< 10.0.26100.10248)
  - Windows 11 Version 25H2
  - Windows 11 Version 25H2 (10.0.26200.0-< 10.0.26200.10248)
  - Windows 11 version 26H1
  - Windows 11 version 26H1 (10.0.28000.0-< 10.0.28000.3779)
  - Windows 11 Version 26H2
  - Windows 11 Version 26H2 (10.0.26300.0-< 10.0.26300.10248)
  - Windows Defender
  - Windows Hyper-V
  - Windows Narrator
  - Windows OLE
  - Windows Server 2016
  - Windows Server 2016 (10.0.14393.0-< 10.0.14393.9782)
  - Windows Server 2016 (Server Core installation)
  - Windows Server 2016 (Server Core installation) (10.0.14393.0-< 10.0.14393.9782)
  - Windows Server 2019
  - Windows Server 2019 (10.0.17763.0-< 10.0.17763.9623)
  - Windows Server 2019 (Server Core installation)
  - Windows Server 2019 (Server Core installation) (10.0.17763.0-< 10.0.17763.9623)
  - Windows Server 2022
  - Windows Server 2022 (10.0.20348.0-< 10.0.20348.6016)
  - Windows Server 2025
  - Windows Server 2025 (10.0.26100.0-< 10.0.26100.34029)
  - Windows Server 2025 (Server Core installation)
  - Windows Server 2025 (Server Core installation) (10.0.26100.0-< 10.0.26100.34029)
  - Windows Text Shaping
product_versions:
  - product: Windows 10 Version 1607
    range: '>= 10.0.14393.0, < 10.0.14393.9782'
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Exchange Server and Azure API Management vulnerabilities allow unauthenticated network attackers to execute code or manipulate sessions over the network.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Multiple vulnerabilities across Windows Hyper-V, Azure API Management, and Entra Connect enable elevation of privilege.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1203
    technique_name: Exploitation for Client Execution
    evidence: Preview-pane-triggered exploitation across Office applications and Windows Text Shaping enables code execution through preview functionality.
    confidence_band: high
cves:
  - id: CVE-2026-116709
    cvss: 7.5
    epss: 0.00408
    kev_status: "false"
  - id: CVE-2026-116711
    cvss: 8.2
    epss: 0.00426
    kev_status: "false"
  - id: CVE-2026-116713
    cvss: 7.2
    epss: 0.00395
    kev_status: "false"
  - id: CVE-2026-122804
    epss: 0.00543
    kev_status: "false"
  - id: CVE-2026-132566
    epss: 0.02973
    kev_status: "false"
  - id: CVE-2026-139934
    epss: 0.11676
    kev: true
    kev_status: "true"
  - id: CVE-2026-141671
    epss: 0.0093
    kev_status: "false"
  - id: CVE-2026-142748
    epss: 0.9984
    kev: true
    kev_status: "true"
  - id: CVE-2026-144371
    epss: 0.01462
    kev_status: "false"
  - id: CVE-2026-145693
    epss: 0.37377
    kev: true
    kev_status: "true"
  - id: CVE-2026-20961
    epss: 0.01041
    kev_status: "false"
references:
  - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/
  - https://cveawg.mitre.org/api/cve/CVE-2026-116709
  - https://cveawg.mitre.org/api/cve/CVE-2026-116711
  - https://cveawg.mitre.org/api/cve/CVE-2026-116713
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - Detection Engineering
    - CTI
  immediate_actions:
    - action: Apply emergency mitigations or manual mitigation tools for Exchange Server zero-day CVE-2026-145693.
      owner: IT Operations
      due: 24h
      evidence: Microsoft confirms the vulnerability is being actively exploited.
    - action: Rotate credentials and secrets for any Azure API Management-stored or Key Vault-referenced secrets following platform remediation for CVE-2026-139934.
      owner: IT Operations
      due: 24h
      evidence: Microsoft remediated the underlying platform issue on November 19, 2026, but the remediation does not invalidate credentials that may have been exposed prior to the fix.
    - action: Rotate all credentials and secrets stored in or referenced by Azure API Management instances.
      owner: IT Operations
      due: 24h
      evidence: Microsoft confirms CVE-2026-139934 is actively exploited and requires secret rotation.
    - action: Apply emergency mitigations or manual tools via the Exchange on-premises Mitigation Tool for Microsoft Exchange Server.
      owner: IT Operations
      due: 24h
      evidence: CVE-2026-145693 is actively exploited in the wild.
  enrichment_needed:
    - item: Detailed telemetry for InvalidHardMatch synchronization errors following Entra Connect patches.
      owner: SOC
      reason: Verify proper resolution of hard-matching logic abuse attempts.
      evidence: Administrators may observe InvalidHardMatch synchronization errors after patching.
    - item: Detailed telemetry signatures for non-zero-day vulnerabilities in the December 2026 batch
      owner: CTI
      reason: To refine internal detection rules as public exploit POCs emerge.
      evidence: 1,314 CVEs published in the December 2026 Patch Tuesday release.
  hunt_leads:
    - lead: Hunt for anomalous external HTTP/3 or QUIC traffic, abnormal Outlook web sessions originating from external mail drops, and unauthorized modification of synchronized Entra accounts.
      technique_id: T1190
      data_needed:
        - Network proxy logs
        - Exchange message tracking logs
        - Active Directory and Entra Connect synchronization logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Active exploitation confirmed for Azure API Management and Exchange Server zero-days.
  mitigation_plan:
    - priority: immediate
      action: Deploy December 2026 security updates for Windows, Exchange Server, Office, Hyper-V, and dependent infrastructure components.
      owner: IT Operations
      addresses: December 2026 Patch Tuesday CVEs
      evidence: Microsoft addressed 1,314 vulnerabilities in its December 2026 security update release.
    - priority: immediate
      action: Apply December 2026 security updates across all supported Windows, Exchange, Hyper-V, and Office environments.
      owner: IT Operations
      addresses: CVE-2026-116709, CVE-2026-116711, CVE-2026-116713, CVE-2026-139934, CVE-2026-145693, and related December 2026 vulnerabilities
      evidence: CrowdStrike December 2026 Patch Tuesday analysis.
  gaps:
    - Missing downloadable patch details for server-side managed cloud services such as Azure API Management.
    - Comprehensive endpoint telemetry coverage for lower-severity vulnerabilities.
updates:
  - at: "2027-01-02T06:00:34Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-139934; KEV CVE-2026-142748; KEV CVE-2026-145693
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - at: "2027-01-02T08:36:57Z"
    level: L1
    summary: added coverage for Windows +33 products
    sources:
      - crowdstrike
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/
---

## Overview

Microsoft released its December 2026 security updates, addressing 1,314 vulnerabilities across its product ecosystem. The update includes 105 Critical vulnerabilities and four zero-day flaws, of which two are confirmed to be under active exploitation in the wild (CVE-2026-139934 and CVE-2026-145693). Leading risk types by exploitation technique comprise elevation of privilege at 42.6% (561 patches), remote code execution at 29.6% (389 patches), and information disclosure at 16.9% (223 patches). Windows received the highest patch volume with 804, followed by ESU with 706 and Microsoft Office with 281.

## Attack Chain

- Unauthenticated attackers exploit CVE-2026-139934 in Azure API Management via incorrect authorization to achieve elevation of privileges without user interaction.
- Unauthenticated attackers send a specially crafted email to a mailbox to trigger a cross-site scripting weakness (CVE-2026-145693) in Exchange Server, executing code in a victim's Outlook on the web session.
- Attackers leverage preview-pane vectors in Office components such as Visio (CVE-2026-122804), PowerPoint, Outlook, and Windows Text Shaping (CVE-2026-141671) to achieve code execution upon message selection or file viewing.
- Guest administrators or network actors execute virtualization escape and remote code execution techniques against Windows Hyper-V across 38 critical CVEs, including CVE-2026-116709, CVE-2026-116711, CVE-2026-116713, and CVE-2026-144371.

## Impact

Observed impact includes active exploitation of Azure API Management and Exchange Server zero-day vulnerabilities. Potential impact spans unauthenticated remote code execution, domain-wide privilege escalation via Kerberos (CVE-2026-132566) and LSA flaws, cross-tenant compromise via Microsoft Entra Connect (CVE-2026-20961), and hypervisor-level host takeover across Azure and virtualization-dependent endpoints.

## Recommendation

- Apply emergency mitigations or perform manual mitigation using the Exchange on-premises Mitigation Tool for Exchange Server until updates are deployed.
- Perform credential and secret rotation for any Azure API Management-stored or Key Vault-referenced secrets following platform remediation for CVE-2026-139934.
- Review invalid hard-match synchronization errors after patching Microsoft Entra Connect for CVE-2026-20961.
- Prioritize patching for Windows Hyper-V, Kerberos, .NET Framework (CVE-2026-142748), SharePoint, and Microsoft Defender remote code execution vectors.
