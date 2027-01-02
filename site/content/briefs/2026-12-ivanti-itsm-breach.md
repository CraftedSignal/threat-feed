---
brief_id: brief-2026-12-22-ivanti-itsm-breach
event_id: brief-2026-12-22-ivanti-itsm-breach
revision: 5
activity_at: "2027-01-02T08:28:44Z"
revision_history:
  - revision: 2
    at: "2026-12-23T13:23:02Z"
    checksum: sha256:680a519afdb9f93289faf863a60dad677c7e2de90550104b7c37d4366c5579fe
    summary: added coverage for Ivanti ITSM
    changed_fields:
      - lastmod
      - references
      - tags
      - updates
    source_urls:
      - https://www.securityweek.com/ivanti-halts-itsm-cloud-in-response-to-ai-assisted-cyberattack/
  - revision: 3
    at: "2026-12-28T17:53:27Z"
    checksum: sha256:36ce8613566025a9928ef64656c67a461470a257edf85ffc1f11687bcb926ea1
    summary: added coverage for IT Service Management (ITSM) +4 products
    changed_fields:
      - action_plan
      - affected_products
      - content
      - lastmod
      - qa_status
      - references
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/
  - revision: 4
    at: "2027-01-02T08:28:44Z"
    checksum: sha256:ac9eb362a4ed94d887e7d065341011bb4c3daed9a83bcbd80534800a74a3db88
    summary: severity → critical; added CVE-2026-126124 +5
    changed_fields:
      - action_plan
      - affected_products
      - cves
      - lastmod
      - priority_score
      - priority_signals
      - references
      - severity
      - tags
      - ttps
      - updates
    source_urls:
      - https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-ivanti-products-could-allow-for-remote-code-execution_2026-148
  - revision: 5
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:99bd09409ae2bfe0e6ebb463412852390fdbd9e67a27a4310cce8db19a4b0d47
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Storm-3429: Ivanti ITSM credential theft leads to Microsoft Entra and Azure tenant compromise'
slug: 2026-12-ivanti-itsm-breach
description: The threat actor Storm-3429 is using compromised Ivanti IT Service Management (ITSM) credentials to authenticate to customer Microsoft Entra ID tenants, conduct reconnaissance via Microsoft Graph, and exfiltrate data from mailboxes and Azure resources.
date: "2026-12-22T16:23:17Z"
lastmod: "2027-01-02T08:26:41Z"
type: threat
types:
  - threat
severities:
  - critical
actors:
  - Storm-3429
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://socradar.io/blog/ivanti-itsm-breach-storm-3429-microsoft-365/
  observed_at: "2026-12-22T16:23:17Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Content reviewed against Microsoft threat intelligence report.
tags:
  - cloud
  - saas
  - credential-theft
  - supply-chain
  - cloud-security
  - ai-assisted
  - identity
  - reconnaissance
  - ivanti
  - rce
  - sql-injection
  - deserialization
  - authentication-bypass
  - command-injection
vendors:
  - Ivanti
  - Microsoft
products:
  - Azure Kubernetes Service (AKS)
  - Exchange Online
  - IT Service Management (cloud before version 2026.3.1.3)
  - IT Service Management (ITSM)
  - Ivanti IT Service Management (On-Prem) 2025.3 (before 2025.3 Nov 2026 Security Patch)
  - Ivanti IT Service Management (On-Prem) 2025.4 (before 2025.4 Nov 2026 Security Patch)
  - Ivanti IT Service Management (On-Prem) 2026.1 (before 2026.1 Nov 2026 Security Patch)
  - Ivanti IT Service Management (On-Prem) 2026.2 (before 2026.2 Nov 2026 Security Patch)
  - Ivanti ITSM
  - Microsoft 365
  - Microsoft Entra ID
  - Microsoft Graph
  - Virtual Traffic Manager (before version 22.9R7)
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1078
    technique_name: Valid Accounts
    subtechnique_id: T1078.004
    subtechnique_name: Cloud Accounts
    evidence: The actor signs in to Microsoft Entra ID as organizations' Ivanti integrations by using their client secrets, from rotating cloud-hosted IP addresses.
    confidence_band: high
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1082
    technique_name: System Information Discovery
    evidence: Microsoft Graph requests list tenant details, users, groups, directory roles, applications and service principals, and, where the application had Microsoft Intune permissions, managed devices.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1136
    technique_name: Create Account
    subtechnique_id: T1136.003
    subtechnique_name: Cloud Account
    evidence: The actor adds client secrets and certificates to other applications and service principals, then signs in with them.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552
    technique_name: Unsecured Credentials
    subtechnique_id: T1552.004
    subtechnique_name: Private Keys
    evidence: Where the applications had access to Azure resources, the actor retrieved storage account keys and AKS cluster admin credentials.
    confidence_band: high
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1114
    technique_name: Email Collection
    subtechnique_id: T1114.002
    subtechnique_name: Remote Email Collection
    evidence: The actor searches mailboxes for credential terms and retrieves selected messages by ID.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Deserialization of Untrusted Data, allowing a remote unauthenticated attacker to execute code on the server (CVE-2026-126124)
    confidence_band: high
cves:
  - id: CVE-2026-126124
    cvss: 10
    epss: 0.05192
    kev_status: "false"
  - id: CVE-2026-126125
    cvss: 8.8
    epss: 0.02341
    kev_status: "false"
  - id: CVE-2026-126126
    cvss: 8.8
    epss: 0.02508
    kev_status: "false"
  - id: CVE-2026-126127
    cvss: 8.8
    epss: 0.02508
    kev_status: "false"
  - id: CVE-2026-141275
    cvss: 9.8
    epss: 0.21934
    kev_status: "false"
  - id: CVE-2026-142393
    epss: 0.1222
    kev_status: "false"
references:
  - https://socradar.io/blog/ivanti-itsm-breach-storm-3429-microsoft-365/
  - https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US
  - https://x.com/MsftSecIntel/status/2135135786915807389
  - https://thehackernews.com/2026/12/microsoft-links-ivanti-credential-abuse.html
  - https://www.securityweek.com/ivanti-halts-itsm-cloud-in-response-to-ai-assisted-cyberattack/
  - https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/
  - https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-ivanti-products-could-allow-for-remote-code-execution_2026-148
  - https://cveawg.mitre.org/api/cve/CVE-2026-126124
  - https://cveawg.mitre.org/api/cve/CVE-2026-126125
  - https://cveawg.mitre.org/api/cve/CVE-2026-126126
  - https://cveawg.mitre.org/api/cve/CVE-2026-126127
  - https://cveawg.mitre.org/api/cve/CVE-2026-141275
  - https://cveawg.mitre.org/api/cve/CVE-2026-142393
  - https://hub.ivanti.com/s/article/Security-Advisory-Ivanti-ITSM-Multiple-CVEs?language=en_US
  - https://hub.ivanti.com/s/article/Security-Advisory-Ivanti-Virtual-Traffic-Manager-CVE-2026-141275-CVE-2026-142393?language=en_US
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Audit all service principal and application secret activity in Entra ID for suspicious sign-in patterns, particularly for Ivanti-related applications.
      owner: SOC
      due: 24h
      evidence: Microsoft observed Storm-3429 sign in to Entra ID tenants using Ivanti-linked application secrets.
    - action: Rotate all client secrets and remove unauthorized certificates from service principals and applications identified in the tenant.
      owner: IT Operations
      due: 24h
      evidence: The actor adds client secrets and certificates to other applications and service principals.
    - action: Inventory all instances of Ivanti IT Service Management and Virtual Traffic Manager across the enterprise.
      owner: IT Operations
      due: 24h
      evidence: Multiple vulnerabilities have been discovered in Ivanti products, the most severe of which could allow for remote code execution.
    - action: Apply the November 2026 Security Patch to on-premises Ivanti ITSM release branches 2025.3, 2025.4, 2026.1, and 2026.2, or verify cloud deployments have been updated to version 2026.3.1.3.
      owner: IT Operations
      due: 24h
      evidence: for on-premises ITSM, install the November 2026 Security Patch for the installed release branch (2025.3, 2025.4, 2026.1, or 2026.2), and for Virtual Traffic Manager, upgrade to version 22.9R7.
    - action: Upgrade Ivanti Virtual Traffic Manager to version 22.9R7 or later to remediate CVE-2026-141275 and CVE-2026-142393.
      owner: IT Operations
      due: 24h
      evidence: upgrade to version 22.9R7.
  hunt_leads:
    - lead: Hunt for anomalous Microsoft Graph API calls from service principals, specifically those mapping users, roles, or storage account keys.
      technique_id: T1082
      data_needed:
        - Entra ID sign-in logs
        - Microsoft Graph activity logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The actor used Microsoft Graph requests to list tenant details, users, groups, directory roles, and applications.
  mitigation_plan:
    - priority: immediate
      action: Review and restrict application-level RBAC assignments in Exchange Online and Azure, ensuring least privilege for integration service principals.
      owner: IT Operations
      addresses: Unauthorized mailbox and Azure resource access
      evidence: The threat actor leveraged existing application permissions to access storage account keys and mailboxes.
    - priority: immediate
      action: Upgrade Ivanti Virtual Traffic Manager to version 22.9R7 or later.
      owner: IT Operations
      addresses: CVE-2026-141275, CVE-2026-142393
      evidence: upgrade to version 22.9R7.
    - priority: immediate
      action: Apply the November 2026 Security Patch to Ivanti ITSM on-premises installations across branches 2025.3, 2025.4, 2026.1, and 2026.2.
      owner: IT Operations
      addresses: CVE-2026-126124, CVE-2026-126125, CVE-2026-126126, CVE-2026-126127
      evidence: for on-premises ITSM, install the November 2026 Security Patch for the installed release branch (2025.3, 2025.4, 2026.1, or 2026.2)
updates:
  - at: "2026-12-23T13:18:28Z"
    level: L1
    summary: added coverage for Ivanti ITSM
    sources:
      - securityweek
    source_urls:
      - https://www.securityweek.com/ivanti-halts-itsm-cloud-in-response-to-ai-assisted-cyberattack/
  - at: "2026-12-28T17:51:49Z"
    level: L1
    summary: added coverage for IT Service Management (ITSM) +4 products
    sources:
      - microsoft-threat-intel
    source_urls:
      - https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/
  - at: "2027-01-02T08:26:41Z"
    level: L3
    summary: severity → critical; added CVE-2026-126124 +5
    sources:
      - ms-isac
    source_urls:
      - https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-ivanti-products-could-allow-for-remote-code-execution_2026-148
---

## Overview
Since December 18, 2026, the threat actor designated as Storm-3429 has been conducting a campaign targeting Ivanti IT Service Management (ITSM) customers. The campaign follows a confirmed security incident at Ivanti involving unauthorized access to a database that stored credentials shared by customers for their ITSM integrations. Storm-3429 is using these stolen application-level credentials to authenticate into Microsoft Entra ID tenants, automate reconnaissance via Microsoft Graph, and gain access to mailboxes and Azure resources. Microsoft reports the use of an agentic offensive framework (AOF) to automate these post-compromise activities.

## Attack Chain
1. Credential exposure: Ivanti identified unauthorized access to a database containing customer-shared ITSM credentials.
2. Initial access: Storm-3429 uses stolen client secrets to authenticate as organization-owned Ivanti integration applications in Entra ID, bypassing interactive sign-in and MFA.
3. Discovery: The actor leverages Microsoft Graph to enumerate tenants, users, groups, directory roles, applications, service principals, and managed devices.
4. Persistence: The actor adds new client secrets and certificates to existing applications and service principals to maintain long-term access.
5. Azure credential access: If the compromised application has sufficient privileges, the actor retrieves Azure storage account keys, AKS cluster admin credentials, and attempts to access Key Vault secrets and keys.
6. Collection: The actor searches mailboxes for credential-related terms and retrieves targeted email messages.

## Recommendation
- Identify and remove unauthorized credentials, secrets, and certificates added to applications and service principals within Entra ID.
- Audit and rotate client secrets for all Ivanti ITSM-related application registrations.
- Review mailbox access and Role-Based Access Control (RBAC) assignments for applications, specifically focusing on permissions that allow app-only access (e.g., Mail.ReadWrite).
- Use the Microsoft Defender XDR alerts and hunting guidance provided by Microsoft to detect anomalous sign-in patterns and Graph API activity associated with service principals.
