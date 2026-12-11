---
brief_id: brief-2026-12-11-container-tool-installation
event_id: brief-2026-12-11-container-tool-installation
revision: 1
activity_at: "2026-12-11T12:33:50Z"
title: 'Linux container: Unauthorized execution tool installation detection'
slug: 2026-12-container-tool-installation
description: This detection rule identifies the installation of post-exploitation tools within Linux containers, often used by adversaries for reconnaissance and lateral movement.
date: "2026-12-11T12:33:50Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic reflects source EQL query and triage documentation.
tags:
  - cloud-native
  - linux
  - containers
  - execution
  - c2
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1072
    technique_name: Software Deployment Tools
    evidence: This rule flags package installs inside Linux containers for network utilities or interpreters, a strong signal of hands-on activity to enumerate, fetch payloads, and pivot.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1105
    technique_name: Ingress Tool Transfer
    evidence: They run apt/apk/pacman to add curl, netcat, or socat, pull a second stage from an external host, and open a reverse shell.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/cloud_defend/execution_tool_installation.toml
rules:
  - title: Detect Tool Installation via Defend for Containers
    description: Detects the installation of network utilities or interpreters inside Linux containers using common package managers
    platform: sigma
    severity: low
    tactics:
      - command_and_control
      - execution
    techniques:
      - T1072
      - T1105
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
    - action: Deploy the provided Sigma/EQL detection rule to monitor for package manager activity in containers.
      owner: Detection Engineering
      due: 48h
    - action: Audit current container security contexts for privileged mode or unnecessary host path mounts.
      owner: SOC
      due: 7d
  hunt_leads:
    - lead: Identify pods with recent package manager activity using Kubernetes audit logs.
      technique_id: T1072
      data_needed:
        - Kubernetes API server audit logs
        - Runtime process logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Attribute the package install by correlating Kubernetes audit events (exec/attach) and runtime logs.
  mitigation_plan:
    - priority: short_term
      action: Enforce immutability using distroless images and read-only filesystems.
      owner: DevOps
      addresses: T1072
---

## Overview

The Elastic Defend for Containers integration provides visibility into package management activity within Linux containers. Adversaries often install tools such as network utilities (e.g., curl, netcat, socat) or language interpreters (e.g., python, node) to enumerate environments, download secondary payloads, or establish reverse shells after initial compromise. While potentially indicative of malicious hands-on-keyboard activity, this behavior can also arise from legitimate administrative or debugging tasks.

## Attack Chain

Based on observed patterns, the installation of tools typically follows this sequence:
1. Adversary gains an initial shell access to a container via a vulnerability or misconfiguration.
2. Adversary executes a package manager (e.g., apt, apk, yum) to install tools such as curl, netcat, or socat.
3. Adversary uses these tools to download additional malicious payloads from an external source.
4. Adversary leverages the installed tools to enumerate the container and its environment.
5. Adversary pivots or moves laterally to adjacent services or network segments.

## Recommendation

- Deploy the Elastic Defend for Containers integration (version 9.4.0 or later) to capture process execution events within containers.
- Monitor for process creation events where package managers (apt, apk, yum, dnf, etc.) are invoked with install arguments combined with the installation of sensitive tools like network utilities or interpreters.
- Investigate alerts by correlating Kubernetes audit logs (exec/attach) and pod runtime telemetry to distinguish between legitimate operator actions and unauthorized activity.
- Enforce immutability and least privilege by using distroless images, read-only root filesystems, and strict NetworkPolicies to limit egress to known destinations.
- Disable kubectl exec access via RBAC and block privileged pods or hostPath/docker.sock mounts to reduce the potential for post-compromise tool installation.
