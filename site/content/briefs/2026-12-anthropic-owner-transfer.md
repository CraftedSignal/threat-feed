---
brief_id: brief-2026-12-05-anthropic-owner-transfer
event_id: brief-2026-12-05-anthropic-owner-transfer
revision: 1
activity_at: "2026-12-05T01:52:48Z"
title: 'Anthropic: Primary ownership transfer detection'
slug: 2026-12-anthropic-owner-transfer
description: This detection rule identifies the transfer of primary ownership in an Anthropic organization, a critical administrative action that can be abused for account takeover or persistence.
date: "2026-12-05T01:52:48Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
tags:
  - 'Domain: GenAI'
  - 'Platform: Anthropic'
  - 'Data Source: Anthropic Audit Logs'
  - 'Use Case: Identity and Access Audit'
  - 'Use Case: Threat Detection'
vendors:
  - Anthropic
products:
  - Anthropic
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1098
    technique_name: Account Manipulation
    subtechnique_id: T1098.003
    subtechnique_name: Additional Cloud Roles
    evidence: Transferring ownership to an attacker-controlled account can lock out the legitimate administrator from recovery paths that depend on the original owner.
references:
  - https://platform.claude.com/docs/en/api/compliance/activities/list
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/anthropic/privilege_escalation_anthropic_primary_owner_transferred.toml
rules:
  - title: Anthropic Primary Owner Transferred
    description: Detects the transfer of primary ownership within an Anthropic organization using audit logs.
    platform: sigma
    severity: high
    tactics:
      - privilege_escalation
    techniques:
      - T1098
      - T1098.003
    data_sources:
      - configuration
      - anthropic.audit
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the 'Anthropic Primary Owner Transferred' detection rule.
  mitigation_plan:
    - action: Establish an SOP to verify all ownership transfers against existing ticket management or HR offboarding records.
      addresses: Unauthorized transfer
---

## Overview
Primary ownership is the highest administrative authority within an Anthropic organization, covering billing, membership, and organization-wide settings. Transferring ownership to an attacker-controlled account can lock out the legitimate administrator from recovery paths and enable attackers to bypass prior privilege controls.

## Attack Chain
Attackers may escalate privileges within an Anthropic organization before transferring primary ownership to a controlled account to prevent defenders from reversing previous changes.

## Impact
Unauthorized transfer of primary ownership grants full control over the organization's settings, potentially allowing for the modification of security policies, exportation of data, and revocation of administrative access.

## Recommendation
- Deploy the detection logic to monitor for the `primary_owner_transferred` event in the `anthropic.audit` data stream.
- Investigate transfers by verifying them against ticket management or HR offboarding records.
- Upon confirmation of unauthorized activity, engage Anthropic support to recover ownership, revoke the new owner's sessions and keys, and conduct a thorough audit of all administrative actions taken by the new owner account.
