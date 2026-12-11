---
brief_id: brief-2026-12-02-braodo-stealer
event_id: brief-2026-12-02-braodo-stealer
revision: 1
activity_at: "2026-12-02T05:16:53Z"
title: Braodo Stealer network and endpoint behavior correlation
slug: 2026-12-braodo-stealer
description: This analytic detects potential Braodo Stealer activity by correlating Cisco Secure Firewall Threat Defense (FTD) signature detections with other endpoint risk events attributed to the malware campaign.
date: "2026-12-02T05:16:53Z"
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
  likelihood: roughly even chance
tags:
  - malware
  - command-and-control
  - exfiltration
vendors:
  - Cisco
  - Splunk
products:
  - Cisco Secure Firewall Threat Defense
  - Splunk Cloud
  - Splunk Enterprise
  - Splunk Enterprise Security
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071
    technique_name: Application Layer Protocol
    subtechnique_id: T1071.001
    subtechnique_name: Web Protocols
    evidence: The analytic utilizes network-based detections and endpoint risk events to identify the threat.
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1041
    technique_name: Exfiltration Over C2 Channel
    evidence: The associated analytic story and detected behaviors involve activity related to data exfiltration.
references:
  - https://www.snort.org/advisories/talos-rules-2026-10-28
  - https://www.splunk.com/en_us/blog/security/cracking-braodo-stealer-analyzing-python-malware-and-its-obfuscated-loader.html
  - https://github.com/splunk/security_content/blob/main/detections/network/braodo_stealer_behavior_identified.yml
action_plan:
  hunt_leads:
    - lead: Aggregate systems showing both perimeter firewall alerts for Braodo Stealer and internal endpoint risk events to uncover potential data exfiltration paths.
      technique_id: T1041
      data_needed:
        - Risk Data Model
        - Cisco Secure Firewall Threat Defense logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The associated analytic story and detected behaviors involve activity related to data exfiltration.
---

## Overview
This analytic correlates Cisco Secure Firewall Threat Defense Braodo Stealer signature detections with additional risk events associated with the Braodo Stealer analytic story. It identifies systems where both the firewall detection and at least one other distinct Braodo-related analytic produce risk events, grouping related endpoint and network findings for investigation.

## Attack Chain
This detection monitors for the coexistence of network-level signatures and endpoint behaviors on a single system, effectively identifying multi-staged activity associated with the Braodo Stealer campaign.

## Impact
The correlation identifies systems showing evidence of Braodo Stealer network communication and associated endpoint activity, facilitating investigation of potential command and control or exfiltration stages.

## Recommendation
Enable the Cisco Secure Firewall Braodo detection and at least one other detection within the Braodo Stealer analytic story to generate necessary system risk events. Configure asset identification to resolve firewall IPs and endpoint hostnames to a shared IP for accurate correlation.
