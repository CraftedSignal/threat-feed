---
brief_id: brief-2026-12-05-anthropic-api-key-creation
event_id: brief-2026-12-05-anthropic-api-key-creation
revision: 1
activity_at: "2026-12-05T01:52:32Z"
title: 'Anthropic: Unauthorized creation of compliance-scoped API keys'
slug: 2026-12-anthropic-api-key-creation
description: This detection rule identifies the creation of Anthropic API keys with compliance-scoped permissions, which can be leveraged by attackers with administrative access for persistent, programmatic read access to organizational data.
date: "2026-12-05T01:52:32Z"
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
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - GenAI
  - Anthropic
  - Persistence
  - Identity and Access Audit
vendors:
  - Anthropic
products:
  - Claude API
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1098
    technique_name: Account Manipulation
    subtechnique_id: T1098.001
    subtechnique_name: Additional Cloud Credentials
    evidence: Once an attacker has administrative access, creating one gives them programmatic read of chats, files, and membership without an interactive session.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/anthropic/persistence_anthropic_compliance_api_key_created.toml
  - https://platform.claude.com/docs/en/api/compliance/activities/list
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Review existing compliance-scoped API keys against your authorized credentials inventory.
      owner: SOC
      due: 24h
      evidence: False positives section notes that security teams create keys for integration or ingestion, requiring verification against approved inventory.
    - action: Implement the ES|QL query provided in the rule source to flag suspicious API key creations.
      owner: Detection Engineering
      due: 48h
      evidence: Detection rule query monitors logs-anthropic.audit-* data streams for specific compliance scopes.
  hunt_leads:
    - lead: Identify compliance API activity following the creation of suspicious API keys.
      technique_id: T1098.001
      data_needed:
        - anthropic.audit.api_key_id
        - event.action
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Pivot on that api_key_id for later compliance_api_accessed (programmatic use of the new key).
  mitigation_plan:
    - priority: short_term
      action: Revoke unauthorized API keys and investigate the exposure window.
      owner: SOC
      addresses: Unauthorized API key creation
      evidence: Response and remediation section indicates that upon unauthorized creation, revocation and review are required.
---

## Overview

Compliance-scoped API keys in Anthropic grant programmatic read access to organization audit activity, chats, files, and membership data. When an attacker gains administrative access, creating these keys provides a mechanism for persistence without requiring an interactive session. These keys are distinct from administrative API keys and are specifically designed for audit and compliance data retrieval.

## Impact

Unauthorized creation of these keys grants an attacker persistent read access to sensitive organizational information. This access is programmatic and does not require an interactive session, allowing for automated data exfiltration or reconnaissance without typical user-session monitoring.

## Recommendation

- Deploy the provided ES|QL detection rule to your SIEM to monitor for 'api_key_created' events where scopes include 'read:compliance_activities' or 'read:compliance_org_data'.
- Implement a centralized credentials inventory to track all authorized compliance-scoped API keys.
- Upon detection of an unexpected key creation, immediately revoke the API key ID and investigate associated 'compliance_api_accessed' audit logs to determine the extent of data exposure during the key's lifetime.
