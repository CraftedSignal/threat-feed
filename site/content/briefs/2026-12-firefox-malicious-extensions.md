---
brief_id: brief-2026-12-16-firefox-malicious-extensions
event_id: brief-2026-12-16-firefox-malicious-extensions
revision: 3
activity_at: "2026-12-17T17:55:14Z"
revision_history:
  - revision: 2
    at: "2026-12-17T15:57:28Z"
    checksum: sha256:32afff0b5f03e498f5888db801b12148ec6e04fe25d3c1fc8945bff4be46c40a
    summary: Updated lastmod, ttps
    changed_fields:
      - lastmod
      - ttps
  - revision: 3
    at: "2026-12-17T17:55:14Z"
    checksum: sha256:5d014702c0959a743adc52247e6f11dfe38d00ce6d8af6303da4e25fc42df150
    summary: Updated lastmod, ttps
    changed_fields:
      - lastmod
      - ttps
title: Malicious Firefox extensions targeting Banco do Brasil customers
slug: 2026-12-firefox-malicious-extensions
description: Researchers discovered 19 malicious Firefox extensions posing as diagnostic tools used to harvest credentials, session cookies, and one-time codes from Banco do Brasil corporate customers.
date: "2026-12-16T11:57:18Z"
lastmod: "2026-12-17T17:54:44Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://thehackernews.com/2026/12/19-malicious-firefox-extensions-target.html
  observed_at: "2026-12-16T11:57:18Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
vendors:
  - Banco do Brasil
  - Mozilla
products:
  - BB Digital PJ
  - Firefox
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    evidence: According to a blog post published by the bank, the attacks involve the criminals approaching targets via email, SMS, WhatsApp, or a phone call to get them to install malware or a browser extension.
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1176
    technique_name: Software Extensions
    evidence: Researchers have discovered a set of 19 malicious add-ons for Mozilla Firefox that's designed to steal banking credentials.
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1555
    technique_name: Credentials from Password Stores
    evidence: Capture data entered by the victim in every form field, including passwords, along with cookies, localStorage, and sessionStorage from the web browser.
references:
  - https://thehackernews.com/2026/12/19-malicious-firefox-extensions-target.html
action_plan:
  hunt_leads:
    - lead: Identify suspicious user communication patterns or incoming traffic from non-standard domains that encourage the installation of browser-based diagnostic tools or 'support' software, particularly referencing Banco do Brasil.
      technique_id: T1566
      data_needed:
        - Email gateway logs
        - SMS/Messaging platform logs
        - Web proxy/URL filtering logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: The attacks involve the criminals approaching targets via email, SMS, WhatsApp, or a phone call to get them to install malware or a browser extension by pretending to be support personnel.
    - lead: Audit Firefox browser extension lists for the presence of the 19 identified malicious extensions (e.g., 'Verificação Completa Chave', 'Diagnostico Usuario', or extensions associated with keys like 'chavejverificacao[.]com') across corporate workstations.
      technique_id: T1176
      data_needed:
        - Endpoint Detection and Response (EDR) browser configuration telemetry
        - Browser management software (GPO/MDM) logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Researchers have discovered a set of 19 malicious add-ons for Mozilla Firefox that's designed to steal banking credentials.
    - lead: Search for browser processes (firefox.exe) establishing network connections to 53 identified command-and-control (C2) domains while concurrently accessing sensitive web elements like session cookies or local storage within the context of 'autoatendimento.bb.com[.]br'.
      technique_id: T1555
      data_needed:
        - Network flow logs
        - DNS query logs
        - Endpoint browser extension activity logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: The extensions are capable of harvesting internet banking credentials, session cookies and one-time codes from corporate customers of the bank ('autoatendimento.bb.com[.]br') and poll for commands every 1.5 seconds from a remote server.
---

## Overview
Cybersecurity researchers identified 19 malicious Firefox extensions that impersonated diagnostic tools to target corporate customers of Banco do Brasil. These extensions were distributed via the official Mozilla add-ons site.

## Attack Chain
1. Social Engineering: Attackers contact corporate targets via email, SMS, WhatsApp, or phone, posing as support personnel and instructing them to install a Firefox extension to resolve purported technical issues with the BB Digital PJ platform.
2. Installation: Victims are persuaded to install malicious add-ons. One identified extension (Diagnostico Usuarios) was blocked by Mozilla in August 2026.
3. Credential Harvesting: The extensions capture login credentials, cookies, and session data, and use HTML overlays to intercept one-time codes.
4. Command & Control: The extensions poll a remote server for commands to exfiltrate data and perform self-removal.

## Impact
Successful exploitation allows attackers to harvest banking credentials, session cookies, and one-time authorization codes, enabling the manipulation of banking transfers.

## Recommendation
- Audit browser extensions installed on corporate endpoints.
- Educate users to identify and report unsolicited requests to install browser extensions from external support personnel.
