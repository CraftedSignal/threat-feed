---
brief_id: brief-2026-12-15-siemens-building-x-oauth
event_id: brief-2026-12-15-siemens-building-x-oauth
revision: 1
activity_at: "2026-12-15T18:24:46Z"
title: 'Siemens Building X Access: Multiple OAuth vulnerabilities (CVE-2026-101194, CVE-2026-101199)'
slug: 2026-12-siemens-building-x-oauth
description: The Siemens Building X Access mobile application for Android and iOS is vulnerable to OAuth request manipulation and insecure logging of authentication tokens.
date: "2026-12-15T18:24:46Z"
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
  likelihood: likely
qa_status:
  verdict: pass
vendors:
  - Siemens
products:
  - Building X Access for Android
  - Building X Access for iOS
product_versions:
  - product: Building X Access for Android
    range: < V2.3.2
  - product: Building X Access for iOS
    range: < V2.3.2
affected_os:
  - Android
  - iOS
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An unauthenticated remote attacker who can cause a user to participate in a crafted authorization flow could bypass the intended request-to-callback binding and manipulate the OAuth flow.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552
    technique_name: Unsecured Credentials
    evidence: An attacker with the ability to read the affected device's application logs could obtain authentication tokens and access resources authorized to those tokens.
    confidence_band: high
cves:
  - id: CVE-2026-101194
    kev_status: "false"
  - id: CVE-2026-101199
    kev_status: "false"
references:
  - https://www.cisa.gov/news-events/ics-advisories/icsa-26-349-06
  - https://cveawg.mitre.org/api/cve/CVE-2026-101194
  - https://cveawg.mitre.org/api/cve/CVE-2026-101199
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Security Operations
  immediate_actions:
    - action: Patch all instances of Siemens Building X Access for Android and iOS to version V2.3.2 or later.
      owner: IT Operations
      due: 48h
      evidence: Fixed in V2.3.2 per CVE-2026-101194 and CVE-2026-101199 remediations.
  hunt_leads:
    - lead: Identify anomalous external network requests or redirects targeting the Building X Access application authorization flow that deviate from expected OAuth state parameters or originate from suspicious referring domains.
      technique_id: T1190
      data_needed:
        - Network traffic logs
        - Application proxy logs
        - OAuth provider callback logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An unauthenticated remote attacker who can cause a user to participate in a crafted authorization flow could bypass the intended request-to-callback binding and manipulate the OAuth flow.
    - lead: Search device-level system and application logs for the presence of OAuth access or identity tokens that have been inadvertently written to persistent storage.
      technique_id: T1552
      data_needed:
        - Device log management system logs
        - Application-specific logging events
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The affected application writes OAuth access and identity tokens to system logging. An attacker with the ability to read the affected device's application logs could obtain authentication tokens.
  mitigation_plan:
    - priority: immediate
      action: Deploy version V2.3.2 to address CVE-2026-101194 and CVE-2026-101199.
      owner: IT Operations
      addresses: CVE-2026-101194, CVE-2026-101199
      evidence: Fixed release V2.3.2 confirmed in source.
---

## Overview

Siemens has addressed two vulnerabilities in the Building X Access mobile application for Android and iOS affecting all versions prior to V2.3.2. These issues relate to the handling of OAuth authorization tokens and state management, which could lead to unauthorized access to application resources.

### CVE-2026-101194
This vulnerability arises from the use of a fixed state value in OAuth requests, causing insufficient unpredictability. An unauthenticated remote attacker who induces a user to participate in a crafted authorization flow can bypass request-to-callback binding, allowing for manipulation of the OAuth process.

### CVE-2026-101199
This vulnerability involves the insecure logging of OAuth access and identity tokens. Because these tokens are written to system logs, an attacker with local access to the device's logs could extract them and use them to gain authorized access to resources.

## Impact

Attackers could potentially bypass authentication mechanisms or obtain valid session tokens to access protected resources authorized to the victim. These vulnerabilities primarily affect the confidentiality and integrity of session and authorization data within the mobile application context.

## Recommendation

- Update Siemens Building X Access for Android to V2.3.2 or later.
- Update Siemens Building X Access for iOS to V2.3.2 or later.
- For organizations deploying these applications, ensure that security best practices for mobile application management and log protection are enforced to prevent unauthorized access to device telemetry and local storage.
