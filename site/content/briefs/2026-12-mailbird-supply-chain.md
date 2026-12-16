---
brief_id: brief-2026-12-16-mailbird-supply-chain
event_id: brief-2026-12-16-mailbird-supply-chain
revision: 1
activity_at: "2026-12-16T18:39:47Z"
title: Malware found in official Mailbird Next Windows installers
slug: 2026-12-mailbird-supply-chain
description: Mailbird confirmed that some official Windows installers and in-app updates for Mailbird Next version 4.38.2 were modified to include malware.
date: "2026-12-16T18:39:47Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: D
  credibility: "3"
  rating: D3
  likelihood: roughly even chance
vendors:
  - Mailbird
products:
  - Mailbird Next
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1195.002
    technique_name: Compromise Software Supply Chain
    evidence: Some official Windows installers and in-app updates for Mailbird Next, the rebuilt version of the Mailbird email client, were modified to include malware, the company said over the weekend.
references:
  - https://thehackernews.com/2026/12/malware-found-in-official-mailbird.html
iocs:
  - type: domain
    value: bleakmidnight.com
  - type: domain
    value: addwfdf.jkiuy.shop
  - type: hash_sha256
    value: 67d9798210bc4cd697856a794d58589d9a2209254bf036e773c282ab328ce91a
ioc_counts:
  domain: 2
  hash_sha256: 1
action_plan:
  hunt_leads:
    - lead: Search network logs (DNS, proxy, or EDR telemetry) for any outbound connection attempts to the domains 'bleakmidnight.com' or 'addwfdf.jkiuy.shop', originating from host processes associated with Mailbird installations, specifically targeting non-browser applications that may have executed an infected installer or update.
      technique_id: T1195.002
      data_needed:
        - Network connection logs
        - DNS query logs
        - Endpoint Detection and Response (EDR) network telemetry
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The source explicitly names 'bleakmidnight.com' as the primary malware domain and 'addwfdf.jkiuy.shop' as a secondary indicator, advising teams to block these connections and search logs for infected systems.
    - lead: Identify endpoints that have processed the Mailbird Next installer file with the SHA-256 hash '67d9798210bc4cd697856a794d58589d9a2209254bf036e773c282ab328ce91a', as this hash represents the identified tampered 64-bit Windows installer.
      technique_id: T1195.002
      data_needed:
        - File creation/execution logs
        - File integrity monitoring telemetry
        - Antivirus/Endpoint security scan reports
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The source identifies the SHA-256 hash '67d9798210bc4cd697856a794d58589d9a2209254bf036e773c282ab328ce91a' as the specific tampered installer.
---

## Overview
Some official 64-bit Windows installers and in-app updates for Mailbird Next version 4.38.2, released on November 19, 2026, were modified to include malware. The company does not know when the tampering began or was discovered, nor does it specify how the tampering occurred. Version 4.39.1 is an important security update that detects, alerts upon, and removes the identified malware.

## Attack Chain
The malware provided potential broad access to affected computers. Mailbird does not know if any attacker used the access provided by the malware.

## Impact
Compromised systems may have had unauthorized access, though this remains unconfirmed. A clean antivirus scan does not guarantee the absence of malware, and the absence of an alert after updating to 4.39.1 does not rule out potential information access.

## Recommendation
- Upgrade to Mailbird Next version 4.39.1 or later to detect and remove the malware.
- Update antivirus software, run a full scan, and do not bypass Windows security warnings.
- If an alert is triggered: change account passwords from a different trusted device, revoke sessions, and enable MFA.
- Reinstall Windows using trusted media if the computer was affected.
- Block outbound connections to 'bleakmidnight.com'.
- Monitor 'addwfdf.jkiuy.shop' as a secondary indicator.
