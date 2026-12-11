---
brief_id: brief-2026-12-07-runmru-registry-deletion
event_id: brief-2026-12-07-runmru-registry-deletion
revision: 1
activity_at: "2026-12-07T03:06:09Z"
title: Windows RunMRU Registry Key Deletion
slug: 2026-12-runmru-registry-deletion
description: This rule detects the deletion of the RunMRU registry key or its subkeys, an action potentially used to conceal execution history following the use of the Windows Run dialog.
date: "2026-12-07T03:06:09Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - attack.stealth
  - attack.t1070.003
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1070
    technique_name: Indicator Removal
    subtechnique_id: T1070.003
    subtechnique_name: Clear Command History
    evidence: Adversaries may delete this key to cover their tracks after executing commands.
    confidence_band: high
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/windows/registry/registry_delete/registry_delete_runmru.yml
rules:
  - title: Detect RunMRU Registry Key Deletion
    description: Detects attempts to delete the RunMRU registry key or its values, which stores the history of commands executed via the run dialog.
    platform: sigma
    severity: high
    tactics:
      - stealth
    techniques:
      - T1070.003
    data_sources:
      - registry_delete
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy Sigma rule for registry_delete of RunMRU keys
      owner: Detection Engineering
      due: 48h
      evidence: Source rule provided by SigmaHQ
  hunt_leads:
    - lead: Identify registry delete operations targeting RunMRU keys
      technique_id: T1070.003
      data_needed:
        - Endpoint registry deletion telemetry
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: Adversaries may delete this key to cover their tracks after executing commands.
---

## Overview

Adversaries may attempt to clear the history of commands executed via the Windows Run dialog (Win + R) by deleting the RunMRU registry key. This activity has been observed in association with 'clickfix' techniques, where phishing lures instruct users to execute malicious commands through the Run dialog. Deleting these keys serves as a anti-forensic measure to hinder incident response and investigation.

## Recommendation

Deploy the provided Sigma rule to detect registry deletion events targeting the RunMRU path. Investigate any instances where this key or its values are removed, as this is typically indicative of malicious clean-up activity rather than standard system operations.
