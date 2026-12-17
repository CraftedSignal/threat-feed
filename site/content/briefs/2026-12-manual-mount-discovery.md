---
brief_id: brief-2026-12-16-manual-mount-discovery
event_id: brief-2026-12-16-manual-mount-discovery
revision: 1
activity_at: "2026-12-16T11:42:45Z"
title: Manual Mount Discovery via /etc/exports or /etc/fstab
slug: 2026-12-manual-mount-discovery
description: This detection rule identifies adversaries performing reconnaissance on Linux systems by using common command-line utilities to read filesystem and NFS configuration files.
date: "2026-12-16T11:42:45Z"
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
  - discovery
  - linux
  - endpoint
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1082
    technique_name: System Information Discovery
    evidence: Adversaries may inspect /etc/fstab to identify local or remote mount sources and targets.
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1135
    technique_name: Network Share Discovery
    evidence: inspect /etc/exports and export drop-ins to discover directories shared through NFS and the clients permitted to access them.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/discovery_manual_mount_discovery_via_exports_or_fstab.toml
action_plan:
  hunt_leads:
    - lead: Identify execution of text processing utilities (cat, grep, tail, less, more, egrep, fgrep, awk) where command line arguments reference /etc/fstab to identify potential local or remote filesystem mount reconnaissance.
      technique_id: T1082
      data_needed:
        - process.name
        - process.command_line
        - user.name
        - host.hostname
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Adversaries may inspect /etc/fstab to identify local or remote mount sources and targets.
    - lead: Identify execution of text processing utilities (cat, grep, tail, less, more, egrep, fgrep, awk) where command line arguments reference /etc/exports or /etc/exports.d/ to discover NFS shared directories and permitted client access.
      technique_id: T1135
      data_needed:
        - process.name
        - process.command_line
        - user.name
        - host.hostname
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: inspect /etc/exports and export drop-ins to discover directories shared through NFS and the clients permitted to access them.
---

## Overview
Adversaries may perform reconnaissance on Linux systems by inspecting /etc/fstab to identify local or remote mount sources and targets, or by inspecting /etc/exports and export drop-ins to discover directories shared through NFS and the clients permitted to access them. The rule monitors process execution of common utilities (cat, grep, tail, less, more, egrep, fgrep, awk) when they target these specific configuration files.

## Attack Chain
- Reconnaissance: Adversaries use standard command-line tools to read system configuration files, which can assist in identifying targets for lateral movement.

## Impact
Successful reconnaissance allows an attacker to identify potential local or remote mount points and NFS shares, facilitating further lateral movement or privilege escalation.

## Recommendation
- Deploy the EQL-based detection rule to identify suspicious access to /etc/fstab, /etc/exports, or /etc/exports.d/*.exports.
- Investigate process details, command-line arguments, and user context to distinguish between malicious activity and administrative tasks.
- Establish baselines for administrative access to these files and exclude known automated scripts or security tools to reduce false positives.
