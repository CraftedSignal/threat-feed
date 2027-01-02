---
brief_id: brief-2026-12-07-teamviewer-vulnerabilities-0b23f45d
event_id: brief-2026-12-07-teamviewer-vulnerabilities-0b23f45d
revision: 2
activity_at: "2027-01-02T08:48:03Z"
revision_history:
  - revision: 2
    at: "2027-01-02T08:48:03Z"
    checksum: sha256:9283bae953a9e46040ddfe0b889c7c6403542705c60a1dec510af45b5790ad7e
    summary: added coverage for TeamViewer Full Client (Linux < 15.85.6, < 14.7.48901, < 13.2.154041) +3 products
    changed_fields:
      - action_plan
      - affected_os
      - affected_products
      - content
      - lastmod
      - priority_signals
      - references
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://cyber.gc.ca/en/alerts-advisories/teamviewer-security-advisory-av26-1297
title: 'TeamViewer: Security advisory for multiple client and host products (AV26-1297)'
slug: 2026-12-teamviewer-vulnerabilities-0b23f45d
description: TeamViewer has released security updates to address vulnerabilities affecting TeamViewer Full Client and Host applications on Linux and Windows platforms.
date: "2026-12-07T14:37:07Z"
lastmod: "2027-01-02T08:47:34Z"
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
  validation_status: Content reviewed against the official NCSC alert
tags:
  - remote-access
  - vulnerability
  - privilege-escalation
  - local-attack
  - software-update
vendors:
  - TeamViewer
products:
  - Full Client
  - TeamViewer Full Client (Linux < 15.85.6, < 14.7.48901, < 13.2.154041)
  - TeamViewer Full Client (Windows < 15.64.14)
  - TeamViewer Host (Linux < 15.85.6, < 14.7.48901, < 13.2.154041)
  - TeamViewer Host (Windows < 15.64.14)
  - TeamViewer ONE
  - TeamViewer Remote
  - TeamViewer Tensor
affected_os:
  - Linux
  - Windows
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Ein lokaler Angreifer kann mehrere Schwachstellen in TeamViewer Full Client ausnutzen, um seine Privilegien zu erweitern.
    confidence_band: high
references:
  - https://www.ncsc.nl/alerts/kwetsbaarheden-in-teamviewer-remote-tensor-en-one-clients-update-nu
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5517
  - https://cyber.gc.ca/en/alerts-advisories/teamviewer-security-advisory-av26-1297
  - https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1020/
  - https://www.teamviewer.com/en/resources/trust-center/security-bulletins/
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
    - Endpoint Security Team
    - System Administrators
  immediate_actions:
    - action: Inventory all systems running TeamViewer software.
      owner: IT Operations
      due: 24h
      evidence: NCSC advisory recommends updating all vulnerable clients.
    - action: Deploy the latest vendor-provided updates to all TeamViewer clients.
      owner: IT Operations
      due: 48h
      evidence: TeamViewer has released updates that resolve the vulnerabilities.
    - action: Inventory all systems running TeamViewer Full Client to assess exposure to local privilege escalation.
      owner: System Administrators
      evidence: Advisory states multiple vulnerabilities in TeamViewer Full Client allow local privilege escalation.
    - action: Upgrade TeamViewer Full Client and Host for Linux to version 15.85.6, 14.7.48901, or 13.2.154041 (or later)
      owner: IT Operations
      due: 48h
      evidence: TeamViewer Full Client (Linux) and Host (Linux) prior to 15.85.6, 14.7.48901, and 13.2.154041 are affected.
    - action: Upgrade TeamViewer Full Client and Host for Windows to version 15.64.14 or later
      owner: IT Operations
      due: 48h
      evidence: TeamViewer Full Client (Windows) and Host (Windows) prior to 15.64.14 are affected.
  enrichment_needed:
    - item: TeamViewer security bulletin TV-2026-1020
      owner: CTI
      reason: Identify specific CVE identifiers and underlying vulnerability types for telemetry coverage
      evidence: Advisory links to TV-2026-1020 without detailing specific CVE descriptions.
  hunt_leads:
    - lead: Investigate unusual inbound network connections to systems running TeamViewer, especially those originating from unexpected or non-corporate IP ranges.
      data_needed:
        - Network flow logs
        - Firewall connection logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The vulnerability allows an attacker to connect to the system via the internet without credentials.
    - lead: Search for exploitation activity or local privilege escalation attempts associated with TeamViewer Full Client vulnerabilities.
      technique_id: T1068
      data_needed:
        - TeamViewer application logs
        - process execution logs
        - local system telemetry
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Ein lokaler Angreifer kann mehrere Schwachstellen in TeamViewer Full Client ausnutzen, um seine Privilegien zu erweitern.
  mitigation_plan:
    - priority: immediate
      action: Install vendor security updates.
      owner: IT Operations
      addresses: TeamViewer Remote, Tensor, and ONE
      evidence: The NCSC advises that updates resolve the mentioned vulnerabilities.
    - priority: short_term
      action: Apply vendor security updates for TeamViewer Full Client as soon as released.
      owner: Endpoint Security Team
      addresses: TeamViewer Full Client
      evidence: Vulnerabilities affect TeamViewer Full Client.
    - priority: immediate
      action: Apply TeamViewer security updates across all managed Linux and Windows endpoints running affected client and host versions.
      owner: IT Operations
      addresses: TeamViewer Full Client and Host applications
      evidence: The Cyber Centre encourages users and administrators to review the provided web links and apply any necessary updates.
  gaps:
    - Specific fixed version numbers are currently missing from the advisory.
    - Absence of specific CVE IDs and technical exploit details in the advisory.
updates:
  - at: "2027-01-02T08:47:34Z"
    level: L1
    summary: added coverage for Full Client
    sources:
      - bsi
  - at: "2027-01-02T08:47:34Z"
    level: L1
    summary: added coverage for TeamViewer Full Client (Linux < 15.85.6, < 14.7.48901, < 13.2.154041) +3 products
    sources:
      - cccs
    source_urls:
      - https://cyber.gc.ca/en/alerts-advisories/teamviewer-security-advisory-av26-1297
---

## Overview

As of December 22, 2026, TeamViewer published a security advisory addressing multiple vulnerabilities affecting TeamViewer Full Client and Host applications across Linux and Windows operating systems. The affected product versions include TeamViewer Full Client and Host for Linux prior to versions 15.85.6, 14.7.48901, and 13.2.154041, as well as TeamViewer Full Client and Host for Windows prior to version 15.64.14. The advisory urges administrators and users to review the vendor bulletin and apply the required updates.

## Recommendation

- Inventory all systems running TeamViewer Full Client or TeamViewer Host on Linux and Windows.
- Upgrade TeamViewer Full Client and Host for Linux to version 15.85.6, 14.7.48901, 13.2.154041, or later depending on the active release branch.
- Upgrade TeamViewer Full Client and Host for Windows to version 15.64.14 or later.
