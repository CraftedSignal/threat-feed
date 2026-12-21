---
brief_id: brief-2026-12-20-skimming-attacks
event_id: brief-2026-12-20-skimming-attacks
revision: 1
activity_at: "2026-12-20T10:03:45Z"
title: E-commerce websites targeted by WebRTC-based payment card skimmers
slug: 2026-12-skimming-attacks
description: Recent reports document over 100 e-commerce sites infected since September with skimmer code that utilizes WebRTC to exfiltrate payment card data.
date: "2026-12-20T10:03:45Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://arstechnica.com/security/2026/12/credit-card-skimmer-attacks-on-e-commerce-sites-are-back-in-a-big-way/
  observed_at: "2026-12-20T10:03:45Z"
  confidence: medium
source_assessment:
  reliability: B
  credibility: "2"
  likelihood: very likely
vendors:
  - Lowe's
  - Spectrum
  - UserWay
  - Vevor
products:
  - lowes.com
  - spectrum.com
  - UserWay accessibility widget
  - vevor.com
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: The files on the Lowe’s and Vevor sites were altered through compromises of the sites themselves.
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1195
    technique_name: Supply Chain Compromise
    evidence: The file alteration for Spectrum was the result of a compromise of an outside supplier.
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1048
    technique_name: Exfiltration Over Alternative Protocol
    evidence: Instead, they used WebRTC, a protocol for making video calls in web browsers.
references:
  - https://arstechnica.com/security/2026/12/credit-card-skimmer-attacks-on-e-commerce-sites-are-back-in-a-big-way/
action_plan:
  hunt_leads:
    - lead: Monitor web server logs and file integrity monitoring (FIM) systems for unauthorized modifications to payment-processing files or checkout-related scripts.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - File integrity monitoring (FIM) alerts
        - Change management logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The files on the Lowe’s and Vevor sites were altered through compromises of the sites themselves.
    - lead: Audit third-party JavaScript dependencies and accessibility widgets loaded on checkout pages for unexpected external script injections or unauthorized modifications to source code.
      technique_id: T1195
      data_needed:
        - Content Security Policy (CSP) violation reports
        - Inventory of third-party scripts
        - Web server traffic logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: The file alteration for Spectrum was the result of a compromise of an outside supplier. ...an accessibility widget known as UserWay had been modified to add malicious code.
    - lead: Analyze browser-side network activity for WebRTC data channel initiation occurring during checkout flows, specifically filtering for traffic directed to unknown or suspicious TURN/STUN relay servers.
      technique_id: T1048
      data_needed:
        - Browser-based network telemetry
        - Web Application Firewall (WAF) logs
        - Network flow logs
      priority: high
      confidence: medium
      disposition: convert_to_detection
      evidence: Instead, they used WebRTC, a protocol for making video calls in web browsers... The traffic appeared to run through Cloudflare’s relay.
---

## Overview
Since September 2026, over 100 e-commerce properties have been infected with payment card skimming code. Identified sites include lowes.com, spectrum.com, and vevor.com. Compromise methods include direct alteration of site files and supply chain compromises of outside suppliers and third-party widgets.

## Attack Chain
Infected sites serve a small loader script to the shopper's browser. This script establishes an encrypted WebRTC data channel with attacker-controlled infrastructure. The attacker then pushes card-reading code over this channel, which is then used to exfiltrate payment details. Traffic is often obfuscated by passing through relay services, such as Cloudflare’s TURN relay. Some infections involve modification of third-party widgets, such as the UserWay accessibility widget, or the insertion of a single line into card submission forms on websites using specific subscription software.

## Impact
Compromised sites have had payment card-processing files altered to include code that steals credit card details, or loads code that performs such theft, as soon as customers enter their data.

## Recommendation
Remediation details are unknown based on the provided source.
