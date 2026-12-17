---
brief_id: brief-2026-12-15-softseal-spoofing
event_id: brief-2026-12-15-softseal-spoofing
revision: 2
activity_at: "2026-12-17T02:19:41Z"
revision_history:
  - revision: 2
    at: "2026-12-17T02:19:41Z"
    checksum: sha256:23e687904fa2f6130ed1d46f47d6728cd245babaeea38a231273a27de9637f1b
    summary: added coverage for Microsoft 365
    changed_fields:
      - action_plan
      - lastmod
      - priority_signals
      - references
      - tags
      - ttps
      - updates
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/o365/initial_access_entra_id_portal_login_atypical_travel.toml
title: 'Microsoft 365: SoftSeal email authentication bypass technique'
slug: 2026-12-softseal-spoofing
description: Attackers leveraged a chain of legitimate Microsoft 365 features, dubbed SoftSeal, to spoof authentic email addresses from over 100 organizations by bypassing SPF and DMARC checks.
date: "2026-12-15T22:12:53Z"
lastmod: "2026-12-17T02:15:09Z"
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
  - Identity
  - Microsoft 365
  - SaaS
  - Threat Detection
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
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1078
    technique_name: Valid Accounts
    subtechnique_id: T1078.004
    subtechnique_name: Cloud Accounts
    evidence: Adversaries may leverage AiTM phishing kits or brokered credentials to gain unauthorized access.
    confidence_band: high
references:
  - https://www.darkreading.com/perimeter/softseal-flaw-hackers-spoof-100-brands-microsoft-365
  - https://www.bleepingcomputer.com/news/security/microsoft-365-flaw-let-hackers-spoof-100-plus-brands-in-phishing-emails
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/o365/initial_access_entra_id_portal_login_atypical_travel.toml
  - https://www.huntress.com/blog/time-travelers-busted-how-to-detect-impossible-travel-
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Ensure DMARC and DKIM policies are strictly enforced for all organizational domains to minimize spoofing risks.
      owner: IT Operations
      due: 72h
      evidence: Microsoft advises organizations to sign outbound mail with DKIM and enforce DMARC for each domain it sends mail from.
    - action: Implement the detection query in the SIEM to flag successful logins from new geographic regions.
      owner: Detection Engineering
      due: 48h
      evidence: Rule description identifies atypical logins as a indicator of compromise.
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
    - lead: Investigate Microsoft 365 users showing successful logins from high-risk or unexpected ASN providers, specifically hosting providers or bulletproof hosting services.
      technique_id: T1078.004
      data_needed:
        - o365.audit logs
        - source.geo.country_name
        - source.geo.region_name
        - source.as.organization.name
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Hosting-provider ASNs for interactive sign-ins are high-fidelity suspicious.
  mitigation_plan:
    - priority: short_term
      action: Enforce Conditional Access policies requiring MFA and blocking access from unexpected or high-risk geographic locations.
      owner: IT Operations
      addresses: Initial Access
      evidence: Review conditional access policies to ensure they require MFA or block access from unexpected geographies.
updates:
  - at: "2026-12-17T02:15:09Z"
    level: L1
    summary: added coverage for Microsoft 365
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/o365/initial_access_entra_id_portal_login_atypical_travel.toml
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
