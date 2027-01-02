---
brief_id: brief-2027-01-02-microsoft-365-softseal
event_id: brief-2027-01-02-microsoft-365-softseal
revision: 1
activity_at: "2027-01-02T02:50:44Z"
title: 'Microsoft 365: Enhanced Filtering and Inbound Connector Flaw Allows Brand Spoofing and Email Authentication Bypass'
slug: 2027-01-microsoft-365-softseal
description: Threat actors utilized a campaign codenamed SoftSeal to abuse Microsoft 365 tenant inbound connectors and Enhanced Filtering quirks in Exchange Online Protection, spoofing over 100 trusted brands and bypassing SPF and DMARC authentication checks.
date: "2027-01-02T02:50:44Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://thehackernews.com/2026/12/microsoft-365-flaw-let-attackers-spoof.html
  observed_at: "2026-10-02T00:00:00Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Checked against Hacker News reporting and Guardio findings.
tags:
  - email-security
  - cloud-security
  - brand-spoofing
  - dmarc-bypass
  - microsoft-365
vendors:
  - Microsoft
products:
  - Exchange Online Protection
  - Microsoft 365
  - Microsoft Defender for Office 365
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    evidence: Attackers impersonated over 100 trusted brands, including GitHub, Cisco, Accenture, Hilton, American Airlines, and UBS, in a months-long malicious campaign that abused Microsoft 365 to bypass email authentication checks and land on users' inboxes.
    confidence_band: high
references:
  - https://thehackernews.com/2026/12/microsoft-365-flaw-let-attackers-spoof.html
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Audit Microsoft 365 tenants for active inbound connectors configured for on-premises hybrid routing (-ConnectorType OnPremises).
      owner: IT Operations
      due: 24h
      evidence: The attacker sets up a rented VPS as one of these servers and links their own mail server via an inbound connector.
  enrichment_needed:
    - item: SoftSeal campaign infrastructure indicators
      owner: CTI
      reason: Identify specific VPS IPs or tenant domains used by the threat actor during the campaign.
      evidence: The activity is estimated to have sent tens of millions of fully authenticated emails.
  hunt_leads:
    - lead: Hunt for anomalous or newly created inbound connectors in Microsoft 365 associated with external VPS providers or unexpected IP ranges.
      technique_id: T1566
      data_needed:
        - Microsoft 365 Exchange Online audit logs
        - Inbound connector configuration records
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The attacker opens a free Microsoft 365 account and links their own mail server via an inbound connector.
  mitigation_plan:
    - priority: immediate
      action: Verify that Microsoft Defender for Office 365 containment rules blocking forged hybrid inbound connector authentication verdicts are active.
      owner: IT Operations
      addresses: Microsoft 365 Exchange Online Protection
      evidence: In response, Microsoft has deployed a containment rule worldwide in Microsoft Defender for Office 365 that causes messages matching this pattern to fail authentication checks.
  gaps:
    - Lack of granular tenant logs for external campaign infrastructure prior to Microsoft mitigation.
---

## Overview

Starting in October 2026, a malicious campaign codenamed SoftSeal by Guardio leveraged Microsoft 365 tenant features to impersonate over 100 trusted brands, including GitHub, Cisco, Accenture, Hilton, American Airlines, and UBS. The campaign sent tens of millions of fully authenticated emails that bypassed recipient security checks like SPF, DMARC, and ARC, despite the impersonated brands having properly configured email authentication. Following responsible disclosure on November 9, 2026, Microsoft shipped an out-of-band fix for Microsoft Defender for Office 365 on December 6, 2026, and took action against the involved tenants.

## Attack Chain

- The attacker opens a free Microsoft 365 account and links their own mail server via an inbound connector.
- The attacker adds a forged header with an IP copied from the target brand's Sender Policy Framework (SPF), causing Enhanced Filtering to mark spf as passed.
- Microsoft cryptographically signs the bogus SPF verdict and forwards the email through its shared outbound servers.
- The recipient email system implicitly marks the message as safe because it originates from trusted Microsoft infrastructure, allowing DMARC to pass and delivering the message to the inbox.

## Impact

Attackers successfully spoofed over 100 trusted brands and sent tens of millions of fully authenticated fraudulent emails over a months-long campaign. Microsoft stated there is no evidence of unauthorized access to customer tenants, mailboxes, or data.

## Recommendation

- Review and audit inbound connectors across all Microsoft 365 tenants to ensure unauthorized or unverified on-premises connectors are disabled.
- Validate that Microsoft Defender for Office 365 containment rules are active to prevent messages matching the SoftSeal relay pattern from bypassing authentication checks.
- Monitor outbound and inbound mail flow anomalies associated with hybrid inbound connectors configured as OnPremises.
