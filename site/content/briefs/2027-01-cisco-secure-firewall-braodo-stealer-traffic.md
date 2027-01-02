---
brief_id: brief-2027-01-02-cisco-secure-firewall-braodo-stealer-traffic
event_id: brief-2027-01-02-cisco-secure-firewall-braodo-stealer-traffic
revision: 1
activity_at: "2027-01-02T03:47:07Z"
title: 'Cisco Secure Firewall: Braodo Stealer Command and Control Traffic Detection'
slug: 2027-01-cisco-secure-firewall-braodo-stealer-traffic
description: This analytic detects Cisco Secure Firewall Threat Defense intrusion events for the Talos Snort 3 Braodo Stealer command-and-control signatures 67385 and 67386.
date: "2027-01-02T03:47:07Z"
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
  validation_status: Checked against Splunk security content schema and source metadata.
tags:
  - network
  - braodo-stealer
  - intrusion-detection
vendors:
  - Cisco
products:
  - Secure Firewall Threat Defense
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071
    technique_name: Application Layer Protocol
    subtechnique_id: T1071.001
    subtechnique_name: Web Protocols
    evidence: This analytic detects Cisco Secure Firewall Threat Defense intrusion events for the Talos Snort 3 Braodo Stealer command-and-control signatures 67385 and 67386.
    confidence_band: high
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1041
    technique_name: Exfiltration Over C2 Channel
    evidence: Either signature indicates traffic matching a Braodo communication pattern.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/network/cisco_secure_firewall___braodo_stealer_traffic.yml
  - https://www.snort.org/advisories/talos-rules-2026-10-28
  - https://www.splunk.com/en_us/blog/security/cracking-braodo-stealer-analyzing-python-malware-and-its-obfuscated-loader.html
rules:
  - title: Cisco Secure Firewall Braodo Stealer Traffic
    description: Detects Cisco Secure Firewall Threat Defense intrusion events for the Talos Snort 3 Braodo Stealer command-and-control signatures 67385 and 67386.
    platform: sigma
    severity: medium
    tactics:
      - command_and_control
      - exfiltration
    techniques:
      - T1041
      - T1071.001
    data_sources:
      - network
      - cisco
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the Splunk detection analytic for Cisco Secure Firewall Braodo Stealer traffic using SignatureID 67385 and 67386.
      owner: Detection Engineering
      due: 24h
      evidence: This analytic detects Cisco Secure Firewall Threat Defense intrusion events for the Talos Snort 3 Braodo Stealer command-and-control signatures 67385 and 67386.
  enrichment_needed:
    - item: Talos Snort rules 67385 and 67386 payload details
      owner: CTI
      reason: Understand network payload characteristics to assist in threat hunting and scoping.
      evidence: Talos Snort 3 Braodo Stealer command-and-control signatures 67385 and 67386.
  hunt_leads:
    - lead: Hunt for Cisco Secure Firewall intrusion events matching SignatureID 67385 or 67386 to identify internal hosts communicating with Braodo Stealer command and control infrastructure.
      technique_id: T1071.001
      data_needed:
        - Cisco Secure Firewall Threat Defense IntrusionEvent logs
        - src
        - dest
        - SignatureID
        - HTTP_Hostname
        - HTTP_URI
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: cisco_secure_firewall EventType=IntrusionEvent SignatureID IN (67385, 67386)
  mitigation_plan:
    - priority: immediate
      action: Enable malware and file access policy logging on Cisco Secure Firewall Threat Defense and ingest logs via the Splunk Add-on for Cisco Security Cloud.
      owner: IT Operations
      addresses: Braodo Stealer command-and-control traffic
      evidence: The logs are to be ingested using the Splunk Add-on for Cisco Security Cloud. The malware & file access policy must also enable logging.
  gaps:
    - Lack of explicit observable IP or domain indicators in the detection source.
---

## Overview

This security analytic detects network traffic matching the Talos Snort 3 Braodo Stealer command-and-control signatures 67385 and 67386 within Cisco Secure Firewall Threat Defense intrusion events. The detection rule queries the `cisco_secure_firewall` data source for specified IntrusionEvent records, summarizing source, destination, signature ID, rule messages, HTTP hostnames, URIs, and transport details to help analysts triage potential infections.

## Recommendation

- Ingest Cisco Secure Firewall Threat Defense logs using the Splunk Add-on for Cisco Security Cloud, ensuring that malware and file access policy logging is enabled.
- Review triggered intrusion events where SignatureID matches 67385 or 67386 to investigate the source host, destination IP, and related endpoint activity.
- Configure and tune the environment-specific macro settings for index, source, and sourcetype in Splunk to match your Cisco Secure Firewall deployment.
