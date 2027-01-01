---
brief_id: brief-2027-01-01-foxit-admin-console-breach
event_id: brief-2027-01-01-foxit-admin-console-breach
revision: 1
activity_at: "2027-01-01T07:33:49Z"
title: 'Foxit Admin Console: Cross-tenant authorization vulnerability and data breach'
slug: 2027-01-foxit-admin-console-breach
description: Attackers exploited a cross-tenant authorization vulnerability in the Foxit Admin Console to access customer integration settings and credentials, enabling unauthorized sign-ins to Microsoft Entra ID applications.
date: "2027-01-01T07:33:49Z"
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
vendors:
  - Foxit
products:
  - Foxit Admin Console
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
references:
  - https://thehackernews.com/2027/01/foxit-confirms-admin-console-breach.html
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
  immediate_actions:
    - action: Revoke all Foxit-related client secrets in Microsoft Entra ID.
      owner: IT Operations
      due: 2h
      evidence: Foxit also noted that the hotfix does not revoke existing credentials, requiring Admin Console customers to perform the following actions - Revoke the client secret on the app registration created for Foxit single sign-on.
    - action: Hunt for sign-in activity from 149.88.98.71 in Entra sign-in logs.
      owner: SOC
      due: 4h
      evidence: Check for unauthorized sign-ins from the IP address 149.88.98[.]71
  hunt_leads:
    - lead: Identify successful authentication events involving Foxit SSO applications between 07:18 and 07:34 UTC on Dec 31, 2026.
      data_needed:
        - Microsoft Entra Sign-in logs
        - Microsoft Graph Activity logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: On Dec 31, from 07:18 to 07:34 UTC, one address (149.88.98[.]71, user agent python-requests/2.34.2) signed in with client secrets to Foxit apps in 100 different tenants.
  mitigation_plan:
    - priority: immediate
      action: Deploy the latest hotfix for the Foxit Admin Console and pause directory synchronization.
      owner: IT Operations
      addresses: Foxit Admin Console
      evidence: Foxit has released an emergency hotfix for the Foxit Admin Console vulnerability.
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
