---
brief_id: brief-2027-01-01-foxit-admin-console-breach
event_id: brief-2027-01-01-foxit-admin-console-breach
revision: 2
activity_at: "2027-01-02T17:16:37Z"
revision_history:
  - revision: 2
    at: "2027-01-02T17:16:37Z"
    checksum: sha256:91f22064654fa624019ebbead79280cc5672de0e38ae7d3a4cb83a2ad6568363
    summary: added coverage for Foxit Admin Console +2 products
    changed_fields:
      - action_plan
      - affected_products
      - iocs
      - lastmod
      - references
      - tags
      - ttps
      - updates
    source_urls:
      - https://thehackernews.com/2027/01/foxit-breach-may-have-exposed-identity.html
title: 'Foxit Admin Console: Cross-tenant authorization vulnerability and data breach'
slug: 2027-01-foxit-admin-console-breach
description: Attackers exploited a cross-tenant authorization vulnerability in the Foxit Admin Console to access customer integration settings and credentials, enabling unauthorized sign-ins to Microsoft Entra ID applications.
date: "2027-01-01T07:33:49Z"
lastmod: "2027-01-02T17:16:33Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Needs environment validation regarding the impact of secret revocation.
tags:
  - data-breach
  - credential-exposure
  - identity-provider
  - cloud-security
  - api-security
vendors:
  - Foxit
products:
  - Foxit Account
  - Foxit Admin Console
  - Foxit eSign
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1133
    technique_name: External Remote Services
    evidence: Foxit also observed unauthorized sign-ins to Microsoft Entra ID applications.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552.001
    technique_name: Credentials In Files
    evidence: Attackers exploited a cross-tenant authorization vulnerability in Foxit Admin Console and accessed certain customer integration settings and credentials.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: In an advisory released on December 31, 2026, Foxit revealed that unknown attackers exploited a cross-tenant authorization vulnerability in Foxit Admin Console and accessed certain customer integration settings and credentials.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1078
    technique_name: Valid Accounts
    evidence: The issue has since been addressed in an emergency hotfix it deployed on December 30, 2026. That said, the hotfix does not revoke credentials that were already exposed.
    confidence_band: high
references:
  - https://thehackernews.com/2027/01/foxit-confirms-admin-console-breach.html
  - https://thehackernews.com/2027/01/foxit-breach-may-have-exposed-identity.html
iocs:
  - type: ip
    value: 149.88.98.71
ioc_counts:
  ip: 1
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - CTI
  immediate_actions:
    - action: Revoke all Foxit-related client secrets in Microsoft Entra ID.
      owner: IT Operations
      due: 2h
      evidence: Foxit also noted that the hotfix does not revoke existing credentials, requiring Admin Console customers to perform the following actions - Revoke the client secret on the app registration created for Foxit single sign-on.
    - action: Hunt for sign-in activity from 149.88.98.71 in Entra sign-in logs.
      owner: SOC
      due: 4h
      evidence: Check for unauthorized sign-ins from the IP address 149.88.98[.]71
    - action: Block inbound authentication traffic and review logs associated with IP address 149.88.98.71.
      owner: SOC
      due: 24h
      evidence: As a result, customers are required to delete all client secrets used for Foxit directory sync; review configuration with identity provider administrator and replace affected credentials; revoke credentials with other integrations such as Google and Okta if they are exposed; and review unexpected sign-ins from "149.88.98[.]71" and other unrecognized IP addresses.
    - action: Rotate all client secrets used for Foxit directory sync and identity provider integrations including Google, Microsoft, and Okta.
      owner: IT Operations
      due: 24h
      evidence: That said, the hotfix does not revoke credentials that were already exposed. As a result, customers are required to delete all client secrets used for Foxit directory sync; review configuration with identity provider administrator and replace affected credentials; revoke credentials with other integrations such as Google and Okta if they are exposed
    - action: Revoke and replace existing API keys and associated access tokens for all organizations using the Foxit eSign API.
      owner: IT Operations
      due: 24h
      evidence: Organizations using the Foxit eSign API should revoke and replace existing API keys and associated access tokens in accordance with Foxit's security guidance.
  enrichment_needed:
    - item: Additional malicious IP addresses or infrastructure associated with the Foxit Admin Console breach
      owner: CTI
      reason: Foxit noted unrecognized IP addresses beyond 149.88.98.71 were involved in unauthorized sign-ins.
      evidence: review unexpected sign-ins from "149.88.98[.]71" and other unrecognized IP addresses.
  hunt_leads:
    - lead: Identify successful authentication events involving Foxit SSO applications between 07:18 and 07:34 UTC on Dec 31, 2026.
      data_needed:
        - Microsoft Entra Sign-in logs
        - Microsoft Graph Activity logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: On Dec 31, from 07:18 to 07:34 UTC, one address (149.88.98[.]71, user agent python-requests/2.34.2) signed in with client secrets to Foxit apps in 100 different tenants.
    - lead: Hunt for authentication events, API key usage, or administrative configuration changes tied to Foxit integrations and sessions originating from IP 149.88.98.71 or unrecognized external IP addresses.
      technique_id: T1078
      data_needed:
        - Identity provider authentication logs
        - Directory sync audit trails
        - Foxit eSign API access logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: As a result, customers are required to delete all client secrets used for Foxit directory sync; review configuration with identity provider administrator and replace affected credentials; revoke credentials with other integrations such as Google and Okta if they are exposed; and review unexpected sign-ins from "149.88.98[.]71" and other unrecognized IP addresses.
  mitigation_plan:
    - priority: immediate
      action: Deploy the latest hotfix for the Foxit Admin Console and pause directory synchronization.
      owner: IT Operations
      addresses: Foxit Admin Console
      evidence: Foxit has released an emergency hotfix for the Foxit Admin Console vulnerability.
    - priority: immediate
      action: Deploy Foxit emergency hotfix for Foxit Admin Console deployed on December 30, 2026, and manually rotate all exposed secrets, API keys, and identity provider integration tokens.
      owner: IT Operations
      addresses: Foxit Admin Console cross-tenant authorization vulnerability
      evidence: The issue has since been addressed in an emergency hotfix it deployed on December 30, 2026.
  gaps:
    - Complete visibility into whether specific customer directory sync secrets were successfully exfiltrated by threat actors prior to remediation.
updates:
  - at: "2027-01-02T17:16:33Z"
    level: L1
    summary: added coverage for Foxit Admin Console +2 products
    sources:
      - the-hacker-news
    source_urls:
      - https://thehackernews.com/2027/01/foxit-breach-may-have-exposed-identity.html
---

## Overview
Foxit has confirmed a data breach originating from a cross-tenant authorization vulnerability in its Admin Console. The vulnerability allowed unauthorized actors to access customer integration settings and credentials. Following this access, threat actors performed mass unauthorized sign-ins to Microsoft Entra applications configured for Foxit single sign-on (SSO) and directory synchronization. Foxit has deployed an emergency hotfix for the vulnerability but noted that this action does not automatically invalidate previously compromised client secrets.

## Impact
Threat actors leveraged compromised client secrets to perform unauthorized sign-ins across multiple customer tenants. Observed activities following successful authentication included attempts to access Azure Resource Manager, Key Vault, Storage, Cognitive Services, Machine Learning, and Exchange Online. The scope of accessed data is currently under investigation.

## Recommendation
- Review Microsoft Entra audit logs and Microsoft Graph activity logs for sign-in activity associated with the Foxit SSO application registration, specifically investigating activity from December 31, 2026.
- Revoke all client secrets associated with the Foxit SSO and directory synchronization app registrations immediately.
- Rotate any older Foxit-related secrets that are no longer in active use.
- Pause directory synchronization services until the environment has been audited and secured.
- Inspect the application's assigned permissions and administrative consent to determine the extent of potential data exposure (e.g., directory read vs. administrative role assignments).
- Export and preserve all relevant audit and sign-in logs for incident forensic analysis.
