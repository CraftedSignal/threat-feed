---
brief_id: brief-2026-12-15-macos-kcc-dumping
event_id: brief-2026-12-15-macos-kcc-dumping
revision: 1
activity_at: "2026-12-15T17:34:32Z"
title: 'macOS: Kerberos Credential Cache Dumping via kcc Utility'
slug: 2026-12-macos-kcc-dumping
description: This rule identifies the use of the native macOS kcc utility with the copy_cred_cache argument, a technique used by adversaries to dump Kerberos tickets for lateral movement.
date: "2026-12-15T17:34:32Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - credential-access
  - macos
  - threat-detection
affected_os:
  - macOS
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1003
    technique_name: OS Credential Dumping
    evidence: Adversaries may attempt to dump credential material in the form of tickets that can be leveraged for lateral movement.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1558
    technique_name: Steal or Forge Kerberos Tickets
    subtechnique_id: T1558.005
    subtechnique_name: Ccache Files
    evidence: Identifies the use of the Kerberos credential cache (kcc) utility to dump locally cached Kerberos tickets.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/credential_access_kerberosdump_kcc.toml
  - https://github.com/EmpireProject/EmPyre/blob/master/lib/modules/collection/osx/kerberosdump.py
  - https://opensource.apple.com/source/Heimdal/Heimdal-323.12/kuser/kcc-commands.in.auto.html
rules:
  - title: Detect Kerberos Cached Credentials Dumping via kcc
    description: Detects the execution of the kcc utility with the copy_cred_cache argument, which is used to dump Kerberos tickets.
    platform: sigma
    severity: high
    tactics:
      - credential_access
    techniques:
      - T1003
      - T1558.005
    data_sources:
      - process_creation
      - macos
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy the detection rule to all macOS endpoints via Fleet/Elastic Agent.
      owner: Detection Engineering
      due: 48h
      evidence: Rule defined in source metadata.
  hunt_leads:
    - lead: Investigate historical logs for 'kcc' execution to identify previous unauthorized ticket access.
      technique_id: T1558.005
      data_needed:
        - process.name
        - process.args
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Source identifies 'kcc' with 'copy_cred_cache' as a method for credential dumping.
---

## Overview

Adversaries may use the macOS Kerberos credential cache (kcc) utility to extract locally cached Kerberos tickets. This activity, specifically execution of kcc with the copy_cred_cache argument, facilitates credential access and potential lateral movement within a network by leveraging stolen ticket material.

## Impact

Unauthorized extraction of Kerberos tickets allows adversaries to impersonate users or services and move laterally within the environment using stolen identity material.

## Recommendation

Deploy the provided detection rule to monitor for kcc execution with credential-copying arguments. Investigate alerts by identifying the executing user, parent process, and any subsequent network activity. Establish a baseline of administrative tasks to filter out false positives caused by maintenance scripts or legitimate testing.
