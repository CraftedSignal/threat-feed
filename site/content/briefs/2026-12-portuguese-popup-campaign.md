---
brief_id: brief-2026-12-29-portuguese-popup-campaign
event_id: brief-2026-12-29-portuguese-popup-campaign
revision: 1
activity_at: "2026-12-29T16:33:08Z"
title: 'Portuguese Malware Campaign: Browser Extensions for Financial Data Theft'
slug: 2026-12-portuguese-popup-campaign
description: A multistage Windows malware campaign uses social engineering and Microsoft impersonation to deliver malicious browser extensions designed to steal financial information.
date: "2026-12-29T16:33:08Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Content matches source findings without unsupported speculation.
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1176
    technique_name: Software Extensions
    evidence: FortiGuard Labs examines a multistage Windows malware campaign that uses Microsoft impersonation and malicious browser extensions to steal financial data
    confidence_band: high
references:
  - https://feeds.fortinet.com/~/978196715/0/fortinet/blog/threat-research~Portuguese-PopUp-Campaign-Uses-Browser-Extensions-to-Steal-Financial-Data
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Audit enterprise browser endpoints for the presence of unrecognized or non-standard browser extensions.
      owner: IT Operations
      due: 48h
      evidence: Campaign uses malicious browser extensions to steal financial data.
  hunt_leads:
    - lead: Hunt for non-standard browser extension installation events or unauthorized extension IDs in browser configuration directories.
      technique_id: T1176
      data_needed:
        - Endpoint audit logs
        - Browser management console logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Campaign uses browser extensions to steal financial data.
  gaps:
    - Lack of specific IOCs prevents automated block-listing.
---

## Overview
FortiGuard Labs has identified a Windows-based malware campaign targeting users through social engineering. The attackers utilize Microsoft impersonation to lure victims into installing malicious browser extensions. Once installed, these extensions are capable of exfiltrating sensitive financial data from the browser environment.

## Impact
Observed impact includes the unauthorized collection and potential exfiltration of sensitive financial data stored or processed within the victim's web browser.

## Recommendation
- Audit browser extension usage across the organization to identify unauthorized or suspicious add-ons.
- Enforce browser policies that restrict the installation of extensions to approved enterprise-managed stores.
- Educate users on identifying social engineering attempts that impersonate trusted brands or services to trigger malicious software installations.
