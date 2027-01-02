---
brief_id: brief-2027-01-02-sap-netweaver-authentication-bypass
event_id: brief-2027-01-02-sap-netweaver-authentication-bypass
revision: 2
activity_at: "2027-01-02T09:26:03Z"
revision_history:
  - revision: 2
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:5b31dc4df6b7b51e0911faad1085b80a102c18f4d6b3f6af78563afe5d20a922
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'SAP NetWeaver AS ABAP and ABAP Platform: SAML 2.0 authentication bypass (CVE-2026-120017)'
slug: 2027-01-sap-netweaver-authentication-bypass
description: Threat actors are actively exploiting CVE-2026-120017, a maximum-severity authentication bypass flaw in the SAML 2.0 Service Provider of SAP NetWeaver AS ABAP and ABAP Platform, to impersonate privileged accounts.
date: "2027-01-02T09:26:03Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2027-01-02T09:26:03Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: almost certain
qa_status:
  verdict: pass
  validation_status: Checked against The Hacker News report and CVE primary metadata records.
cpes:
  - cpe:2.3:a:sap:netweaver_enterprise_portal:7.50:*:*:*:*:*:*:*
has_poc: true
tags:
  - authentication-bypass
  - sap
  - enterprise-security
  - saml
vendors:
  - SAP
products:
  - SAP NetWeaver AS ABAP and ABAP Platform (SAML2 Service Provider)
  - SAP NetWeaver Enterprise Portal
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An unauthenticated attacker could submit specially crafted data to bypass authentication and impersonate arbitrary users, including privileged accounts.
    confidence_band: high
cves:
  - id: CVE-2025-42884
    cvss: 6.5
    epss: 0.01379
    kev: true
    kev_status: "true"
  - id: CVE-2026-120017
    epss: 0.01286
    kev: true
    kev_status: "true"
references:
  - https://thehackernews.com/2026/12/hackers-exploit-cvss-100-sap-netweaver.html
  - https://cveawg.mitre.org/api/cve/CVE-2025-42884
  - https://cveawg.mitre.org/api/cve/CVE-2026-120017
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - CTI
  immediate_actions:
    - action: Apply official SAP patches released in November 2026 for CVE-2026-120017 on all affected SAP NetWeaver AS ABAP and ABAP Platform environments.
      owner: IT Operations
      due: 24h
      evidence: Threat actors are actively exploiting a now-patched, maximum-severity security flaw impacting the SAP NetWeaver AS ABAP and ABAP Platform, according to Onapsis.
  hunt_leads:
    - lead: Hunt for automated bursts of SAML POST requests submitting forged SAML responses to the Assertion Consumer Service or ICF services.
      technique_id: T1190
      data_needed:
        - Web access logs
        - SAP Internet Communication Framework (ICF) logs
        - HTTP POST telemetry for /sap/saml2/sp/acs/*
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Send forged SAML Responses to the ACS (POST /sap/saml2/sp/acs/<client>) in quick succession.
    - lead: Audit successful authentication events and post-logon activity for privileged accounts such as DDIC and SAP*.
      technique_id: T1078
      data_needed:
        - SAP security audit logs
        - User logon records
        - RFC and web service execution logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Onapsis is urging organizations to check for... review successful logons of DDIC, SAP* and other privileged accounts in audit logs
  mitigation_plan:
    - priority: immediate
      action: Apply SAP security notes patching CVE-2026-120017 across all vulnerable SAP NetWeaver AS ABAP and ABAP Platform instances.
      owner: IT Operations
      addresses: CVE-2026-120017
      evidence: 'The vulnerability in question is CVE-2026-120017 (CVSS score: 10.0), which relates to a case of missing authentication in SAP NetWeaver AS ABAP and ABAP Platform. It was patched by SAP last month.'
  gaps:
    - Exact SAP patch note numbers and specific software version strings for fixed releases were not supplied in the source text.
---

## Overview

Threat actors are actively exploiting a maximum-severity security flaw impacting the SAP NetWeaver AS ABAP and ABAP Platform, designated as CVE-2026-120017 with a CVSS score of 10.0. Disclosed and patched by SAP in November 2026, the vulnerability involves missing verification of incoming authentication assertions in the SAML 2.0 Service Provider. Unauthenticated attackers can submit specially crafted data to forge a valid SAML authentication response, bypass authentication, and impersonate arbitrary users, including built-in privileged accounts such as DDIC and SAP*. According to Onapsis, automated exploitation activity was detected in the second week of December 2026, prompting CISA to add the vulnerability to its Known Exploited Vulnerabilities catalog on December 16, 2026.

Additionally, the report notes in-the-wild exploitation of CVE-2025-42884 (CVSS score: 6.5), a separate vulnerability in SAP NetWeaver Enterprise Portal that allows unauthenticated JNDI environment property injection and information disclosure.

## Attack Chain

- Attackers confirm the target is a live SAP system and download the SAML 2.0 Service Provider metadata from `/sap/saml2/sp/metadata`.
- Attackers request the Fiori launchpad (`/sap/bc/ui2/flp`) for the target client.
- Attackers send forged, unsigned SAML Responses to the Assertion Consumer Service (`POST /sap/saml2/sp/acs/<client>`) or any ICF service with SAML 2.0 enabled, naming standard privileged users like `DDIC` and `SAP*` in quick succession.

## Impact

Successful exploitation results in full system compromise of the affected SAP instance, with potential impact extending to connected components and systems beyond the primary target due to unauthorized execution and administrative access using impersonated privileged accounts.

## Recommendation

- Apply the vendor patches released by SAP in November 2026 immediately for CVE-2026-120017 across all affected SAP NetWeaver AS ABAP and ABAP Platform instances.
- Review audit logs for successful logons of privileged accounts such as `DDIC` and `SAP*`.
- Inspect web server and application telemetry for bursts of SAML POST requests carrying a `SAMLResponse` to the ACS endpoint or ICF services.
- Check for newly created user accounts, unauthorized changes to roles and authorizations, and unexpected RFC or web service calls executed by impersonated accounts.
