---
brief_id: brief-2026-12-15-softseal-spoofing
event_id: brief-2026-12-15-softseal-spoofing
revision: 1
activity_at: "2026-12-15T22:12:53Z"
title: 'Microsoft 365: SoftSeal email authentication bypass technique'
slug: 2026-12-softseal-spoofing
description: Attackers leveraged a chain of legitimate Microsoft 365 features, dubbed SoftSeal, to spoof authentic email addresses from over 100 organizations by bypassing SPF and DMARC checks.
date: "2026-12-15T22:12:53Z"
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
tags:
  - phishing
  - cloud
  - email-security
  - spoofing
vendors:
  - Microsoft
products:
  - Microsoft 365
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    subtechnique_id: T1566.002
    subtechnique_name: Spearphishing Link
    evidence: Guardio on Dec. 14 detailed a phishing campaign where attackers sent emails impersonating more than 100 different organizations.
    confidence_band: high
references:
  - https://www.darkreading.com/perimeter/softseal-flaw-hackers-spoof-100-brands-microsoft-365
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Ensure DMARC and DKIM policies are strictly enforced for all organizational domains to minimize spoofing risks.
      owner: IT Operations
      due: 72h
      evidence: Microsoft advises organizations to sign outbound mail with DKIM and enforce DMARC for each domain it sends mail from.
  hunt_leads:
    - lead: Review historical email logs for suspicious messages that passed SPF/DMARC checks but were associated with anomalous sender configurations or external connectors.
      technique_id: T1566.002
      data_needed:
        - Exchange Online message trace logs
        - Email header analysis (Received headers)
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The technique involves injecting fake Received headers and leveraging Enhanced Filtering for Connectors.
---

## Overview

Guardio identified a phishing campaign, active since October 2026, that utilized a technique named SoftSeal to impersonate more than 100 organizations, including Cisco, GitHub, Accenture, and Hilton. The technique exploits a vulnerability in how Microsoft 365 verifies email origins in hybrid environments. Attackers created free Microsoft 365 tenants to relay malicious messages that passed SPF, DMARC, and ARC authentication checks, effectively spoofing legitimate corporate domains. Microsoft deployed a global containment rule on December 6, 2026, to block the SoftSeal pattern.

## Attack Chain

1. Attacker creates a free Microsoft 365 tenant.
2. Attacker sets up an Inbound Connector pointing to an external mail server.
3. Attacker injects a fake "Received" header into the email, containing an IP address copied from the target's public SPF record.
4. Attacker configures "Enhanced Filtering for Connectors" to force Exchange to validate SPF against the spoofed IP in the header rather than the actual connecting IP.
5. Microsoft's backend incorrectly validates the email, stamping it "spf=pass" and applying a valid ARC seal.
6. The email is relayed through Microsoft's shared outbound IP pools to the victim's inbox, appearing as an authenticated message from the target brand.

## Impact

Guardio estimates that tens of millions of phishing emails were sent using this technique, successfully impersonating over 100 major brands. The emails bypassed existing security controls, reaching end-user inboxes as authenticated messages.

## Recommendation

- No user action is required for remediation, as Microsoft has implemented a global containment rule.
- Organizations should sign all outbound email with DKIM.
- Enforce DMARC for every domain used for organizational email communication to provide defense-in-depth against unauthorized spoofing.
