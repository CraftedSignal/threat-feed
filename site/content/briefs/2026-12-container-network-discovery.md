---
brief_id: brief-2026-12-11-container-network-discovery
event_id: brief-2026-12-11-container-network-discovery
revision: 1
activity_at: "2026-12-11T12:38:15Z"
title: Detection of Suspicious Network Tool Execution in Containers
slug: 2026-12-container-network-discovery
description: This rule monitors the execution of common network reconnaissance and traffic analysis utilities within Linux containers to identify potential unauthorized network activity.
date: "2026-12-11T12:38:15Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:kubernetes:kubernetes:*:*:*:*:*:*:*:*
tags:
  - containers
  - linux
  - discovery
  - reconnaissance
  - threat-detection
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1046
    technique_name: Network Service Discovery
    evidence: Adversaries exploit network tools within containers for reconnaissance or lateral movement, leveraging utilities like nc or nmap to map networks or intercept traffic.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1105
    technique_name: Ingress Tool Transfer
    evidence: Adversaries exploit network tools within containers for reconnaissance or lateral movement, leveraging utilities like nc or nmap to map networks or intercept traffic.
    confidence_band: high
  - tactic_id: TA0043
    tactic_name: Reconnaissance
    technique_id: T1595
    technique_name: Active Scanning
    evidence: Adversaries exploit network tools within containers for reconnaissance or lateral movement, leveraging utilities like nc or nmap to map networks or intercept traffic.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1040
    technique_name: Network Sniffing
    evidence: Adversaries exploit network tools within containers for reconnaissance or lateral movement, leveraging utilities like nc or nmap to map networks or intercept traffic.
    confidence_band: high
cves:
  - id: CVE-2021-25741
    cvss: 8.8
    epss: 0.07964
    kev_status: "false"
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/discovery_suspicious_network_tool_launched_inside_container.toml
  - https://sysdig.com/blog/cve-2021-25741-kubelet-falco/
rules:
  - title: Suspicious Network Tool Launched Inside A Container
    description: Detects common network utilities being executed inside a containerized environment, which may indicate malicious reconnaissance or network sniffing activity.
    platform: sigma
    severity: low
    tactics:
      - command_and_control
      - credential_access
      - discovery
      - reconnaissance
    techniques:
      - T1040
      - T1046
      - T1105
      - T1595
    data_sources:
      - process_creation
      - linux
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the detection rule and tune against known administrative container activity.
      owner: Detection Engineering
      due: 48h
      evidence: Rule description identifies the need for tuning due to expected high false positives.
  hunt_leads:
    - lead: Investigate containers where network utilities were executed without a corresponding documented maintenance ticket or automated task.
      technique_id: T1046
      data_needed:
        - Process creation events containing container metadata
        - Container orchestration logs
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: Process arguments and user context provide insight into intent.
---

## Overview

Adversaries often leverage network utilities such as nmap, netcat, tcpdump, and others within compromised containers to conduct internal network reconnaissance, traffic interception, or lateral movement. This detection identifies the execution of these binaries when they are launched within a containerized Linux environment. Because these utilities are also used for legitimate maintenance and troubleshooting, this rule is expected to generate a high volume of alerts.

## Recommendation

- Deploy the provided detection logic to monitor process execution within container environments.
- Baseline your container environment to identify legitimate administrative or automated scripts that require these network utilities.
- Implement granular allowlists for specific container IDs, service accounts, or labels that require network tools for authorized maintenance, reducing false positive volume.
- When an alert triggers, investigate the container's deployment metadata, user context, and subsequent network logs to determine if the tool usage matches established operational norms.
