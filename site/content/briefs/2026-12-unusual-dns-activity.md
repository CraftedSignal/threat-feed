---
brief_id: brief-2026-12-11-unusual-dns-activity
event_id: brief-2026-12-11-unusual-dns-activity
revision: 1
activity_at: "2026-12-11T18:32:30Z"
title: Unusual DNS Activity Detection
slug: 2026-12-unusual-dns-activity
description: Elastic provides a machine learning-based detection rule to identify atypical DNS queries indicative of potential command-and-control, data exfiltration, or initial access activity.
date: "2026-12-11T18:32:30Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
tags:
  - network
  - endpoint
  - anomaly-detection
  - machine-learning
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071
    technique_name: Application Layer Protocol
    subtechnique_id: T1071.004
    subtechnique_name: DNS
    evidence: The rule detects rare DNS queries which can be used by malware for command-and-control communication.
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1568
    technique_name: Dynamic Resolution
    evidence: Adversaries exploit DNS by using rare domains for malicious activities like phishing or command-and-control.
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1048
    technique_name: Exfiltration Over Alternative Protocol
    evidence: The detection rule identifies atypical DNS queries, signaling potential threats such as unauthorized access or data exfiltration.
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    evidence: For example, when a user clicks on a link in a phishing email or opens a malicious document, a request may be sent to download and run a payload from an uncommon domain.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/ml/command_and_control_ml_rare_dns_question.toml
  - https://www.elastic.co/guide/en/security/current/prebuilt-ml-jobs.html
action_plan:
  hunt_leads:
    - lead: Group unique DNS query names by source host and cross-reference against known dynamic DNS providers or domains that lack typical organizational reputation to identify potential dynamic resolution infrastructure.
      technique_id: T1568
      data_needed:
        - dns.question.name
        - source.ip
        - host.name
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Adversaries exploit DNS by using rare domains for malicious activities like phishing or command-and-control.
    - lead: Identify endpoints generating high volumes of unique, low-prevalence DNS queries, specifically looking for long or encoded strings in the subdomain structure indicative of data exfiltration via DNS tunneling.
      technique_id: T1048
      data_needed:
        - dns.question.name
        - source.ip
        - event.dataset
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: The detection rule identifies atypical DNS queries, signaling potential threats such as unauthorized access or data exfiltration.
    - lead: Analyze DNS request logs for rare domains immediately following the execution of suspicious processes (e.g., browsers, document readers) on user endpoints to identify potential payload downloads initiated by phishing.
      technique_id: T1566
      data_needed:
        - dns.question.name
        - process.name
        - user.name
        - source.ip
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: For example, when a user clicks on a link in a phishing email or opens a malicious document, a request may be sent to download and run a payload from an uncommon domain.
---

## Overview
The 'Unusual DNS Activity' rule uses machine learning to identify rare and atypical DNS queries in an environment. This behavior can be indicative of malicious activity, including initial access, persistence, command-and-control, or data exfiltration.

## Attack Chain
The rule identifies potential activity across several stages of the MITRE ATT&CK framework, including:
- **Initial Access**: Identification of requests to uncommon domains often triggered by malicious documents or phishing links.
- **Command and Control**: Detection of communication with rare domains used for C2 signaling or malware-driven dynamic resolution.
- **Exfiltration**: Identification of anomalous DNS queries that may signal unauthorized data exfiltration.

## Impact
Unusual DNS queries may indicate that a host is interacting with malicious infrastructure, potentially facilitating payload delivery, C2 communication, or data exfiltration.

## Recommendation
- Deploy the 'Unusual DNS Activity' rule by installing the required Machine Learning jobs and configuring either the Elastic Defend or Network Packet Capture integrations.
- Investigate triggers by reviewing DNS logs and correlating with endpoint process and user activity.
- Reduce false positives by excluding legitimate internal applications, cloud services, security tools, and known software update servers from the baseline.
