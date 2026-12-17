---
brief_id: brief-2026-12-16-docker-log-truncation
event_id: brief-2026-12-16-docker-log-truncation
revision: 1
activity_at: "2026-12-16T11:42:12Z"
title: Docker Container Log Truncation via Truncate Utility
slug: 2026-12-docker-log-truncation
description: Adversaries may use the truncate utility to set Docker container JSON log files to zero bytes to remove evidence of malicious activity.
date: "2026-12-16T11:42:12Z"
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
  validation_status: Detection logic verified against provided EQL/metadata
tags:
  - defense-evasion
  - linux
  - docker
vendors:
  - Docker
products:
  - Docker
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1070
    technique_name: Indicator Removal
    subtechnique_id: T1070.002
    subtechnique_name: Clear Linux or Mac System Logs
    evidence: Adversaries may truncate container logs to remove evidence of activity and impede incident investigation.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_docker_container_log_truncation.toml
rules:
  - title: Detect Docker Container Log Truncation
    description: Detects the truncate utility setting a Docker container JSON log file to zero bytes, which may indicate an attempt to conceal activity.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
    techniques:
      - T1070.002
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
    - action: Deploy the 'Docker Container Log Truncation' detection rule
      owner: Detection Engineering
      due: 48h
      evidence: Rule provided in source content to address T1070.002
  mitigation_plan:
    - priority: short_term
      action: Configure remote log shipping for all critical container workloads
      owner: IT Operations
      addresses: Docker log visibility/integrity
      evidence: Standard practice to prevent log tampering as noted in triage section
---

## Overview
Adversaries can use the Linux truncate utility to set Docker container log files (typically located in /var/lib/docker/containers/) to zero bytes. This action immediately deletes locally stored container output, which can impede incident investigation by removing documentation of previous malicious actions.

## Impact
The truncation of container logs results in the permanent loss of local log data. This can conceal activity such as suspicious command execution, payload delivery, or credential access that occurred within the affected container.

## Recommendation
- Deploy the provided detection rule to identify when the truncate utility is used with size-zero arguments against files in the Docker container directory.
- Implement remote log shipping for all container logs to ensure that local file tampering does not destroy evidence.
- Configure log rotation and restricted filesystem permissions on host systems to prevent unauthorized modification of container log files.
- Monitor for repeated truncation activity, which may indicate an attempt to systematically clear logs across multiple containers or system audit files.
