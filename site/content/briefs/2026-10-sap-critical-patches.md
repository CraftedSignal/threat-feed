---
brief_id: brief-2026-10-sap-critical-patches
event_id: brief-2026-10-sap-critical-patches
revision: 3
activity_at: "2026-12-21T20:17:57Z"
revision_history:
  - revision: 2
    at: "2026-12-21T20:17:57Z"
    checksum: sha256:f291923c399c9d69d204296c482fd89c5a5411b73dd8dea4851bf487e673c626
    summary: Updated action_plan, affected_products, content, lastmod, priority, priority_score, priority_signals, references, ttps
    changed_fields:
      - action_plan
      - affected_products
      - content
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - ttps
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:a96dc9a284ff89ff3e80c2d8da8d564dd1c155821216cdd790a5c2b1018d62a5
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Critical Vulnerabilities in SAP NetWeaver and S/4HANA
slug: 2026-10-sap-critical-patches
description: SAP has released security updates addressing four critical-severity vulnerabilities, including SSRF, code injection, and authorization bypasses, across multiple enterprise platforms.
date: "2026-10-14T06:22:11Z"
lastmod: "2026-12-21T20:17:28Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Source confirmed vulnerabilities; patch application required.
tags:
  - vulnerability
  - enterprise-software
  - patch-management
vendors:
  - SAP
products:
  - SAP Cloud SDK for Python
  - SAP Manufacturing Integration and Intelligence
  - SAP NetWeaver Visual Composer
  - SAP S/4HANA
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Missing authorization check in Manufacturing Integration and Intelligence that could allow an attacker... to create an administrator account.
    confidence_band: high
cves:
  - id: CVE-2026-89111
    cvss: 10
    epss: 0.00455
    kev_status: "false"
  - id: CVE-2026-89110
    cvss: 9.9
    epss: 0.00401
    kev_status: "false"
  - id: CVE-2026-89107
    cvss: 9.9
    epss: 0.00481
    kev_status: "false"
  - id: CVE-2026-89108
    cvss: 9.1
    epss: 0.00386
    kev_status: "false"
references:
  - https://www.securityweek.com/sap-patches-critical-netweaver-s-4hana-vulnerabilities/
  - https://www.cve.org/CVERecord?id=CVE-2026-89111
  - https://github.com/SAP/cloud-sdk-python/security/advisories/GHSA-4mv3-jxxm-9cx2
  - https://www.cve.org/CVERecord?id=CVE-2026-89110
  - https://me.sap.com/notes/3797111
  - https://www.cve.org/CVERecord?id=CVE-2026-89107
  - https://me.sap.com/notes/3805589
  - https://www.cve.org/CVERecord?id=CVE-2026-89108
  - https://me.sap.com/notes/3798788
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Security Operations
  immediate_actions:
    - action: Patch SAP systems against CVE-2026-89111, CVE-2026-89110, CVE-2026-89107, and CVE-2026-89108.
      owner: IT Operations
      due: 48h
      evidence: SAP October 2026 Security Patch Day advisory
  hunt_leads:
    - lead: With the MII and Java application-server owners, review current elevated accounts and available provisioning or change records against approved administration. Investigate accounts created outside the authorized process; the source does not provide an event ID or a validated automated detector.
      technique_id: T1068
      data_needed:
        - Current Java application-server elevated-account inventory
        - Approved MII administration and account-provisioning records, if collected
      disposition: close_gap_first
      evidence: The SAP CNA for CVE-2026-89108 describes an MII administrator provisioning an elevated account on the underlying Java application server.
  mitigation_plan:
    - priority: immediate
      action: Review and restrict administrative roles within Manufacturing Integration and Intelligence.
      owner: Security Operations
      addresses: CVE-2026-89108
      evidence: Source documentation on missing authorization checks
---

## Scope

This advisory covers four distinct SAP subjects, not a complete Patch Day release count. CVE-2026-89107 concerns ABAP code injection in S/4HANA rule-definition functionality. CVE-2026-89110 concerns insufficient authorization for internal operations through NetWeaver Visual Composer. CVE-2026-89108 can let an MII administrator provision elevated accounts on the underlying Java application server. CVE-2026-89111 concerns multi-tenant SAP Cloud SDK for Python: attacker influence over tenant-subdomain selection can redirect OAuth2 token requests and expose client credentials. The exposed secret is not necessarily an OAuth2 token.

## Impact

These issues have different component, privilege and configuration conditions. The primary records establish potential credential disclosure, unauthorized operations, code injection or elevated-account provisioning; they do not establish that every SAP deployment has every outcome or certify exploitation in the wild.

## Recommendation


Apply the product- and release-specific SAP fixes referenced by the CNA: Security Notes 3805589 (S/4HANA, CVE-2026-89107), 3798788 (MII, CVE-2026-89108), and 3797111 (NetWeaver Visual Composer, CVE-2026-89110), following each note's prerequisites and verification instructions. For SAP Cloud SDK for Python, CVE-2026-89111 was fixed in 0.45.2, reintroduced in 0.53.0, and fixed again in 0.55.1; use a maintained release containing the restored validation. Verify each deployed component independently.
