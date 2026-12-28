---
brief_id: brief-2026-12-16-github-bot-asn-anomaly
event_id: brief-2026-12-16-github-bot-asn-anomaly
revision: 1
activity_at: "2026-12-16T11:43:13Z"
title: 'GitHub Bot Activity: Secret or Webhook Creation from New ASN'
slug: 2026-12-github-bot-asn-anomaly
description: This rule detects potential unauthorized persistence or data collection by identifying GitHub App installation tokens performing sensitive actions from an ASN not previously associated with that bot in the last 7 days.
date: "2026-12-16T11:43:13Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Detection logic requires implementation in Elastic Security (ES|QL)
tags:
  - cloud
  - saas
  - github
  - persistence
  - ueba
vendors:
  - GitHub
products:
  - github.com
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1098
    technique_name: Account Manipulation
    subtechnique_id: T1098.001
    subtechnique_name: Additional Cloud Credentials
    evidence: Adversaries with a GitHub App token that has administration permissions can plant secrets for persistence or webhooks to exfiltrate repository events.
    confidence_band: high
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1213
    technique_name: Data from Information Repositories
    subtechnique_id: T1213.003
    subtechnique_name: Code Repositories
    evidence: Adversaries with a GitHub App token that has administration permissions can plant secrets for persistence or webhooks to exfiltrate repository events.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/github/persistence_github_bot_secret_or_webhook_from_new_asn.toml
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Implement the ES|QL detection rule in the security monitoring platform to track GitHub App token activity from new ASNs.
      owner: Detection Engineering
      due: 48h
      evidence: Source provides a production-ready detection rule for GitHub audit logs.
  hunt_leads:
    - lead: Investigate GitHub App installation tokens originating from residential, mobile, or proxy networks instead of expected cloud provider ASNs.
      technique_id: T1098.001
      data_needed:
        - GitHub Audit Logs
        - Source IP ASN
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Compare the ASN and Esql.user_agent_values with the app's normal egress and client.
---

## Overview

This detection rule identifies suspicious behavior from GitHub App installation tokens. Adversaries who have compromised a GitHub App token with administrative permissions can perform unauthorized actions such as creating or updating repository secrets to establish persistence, or modifying webhooks to exfiltrate repository events. The rule specifically alerts when these sensitive actions occur from an Autonomous System (ASN) that the bot has not utilized within the preceding 7-day window.

## Impact

Compromised GitHub App tokens can be used to plant persistent backdoors via secrets or exfiltrate sensitive repository data by configuring rogue webhooks. Because these actions are performed via valid programmatic tokens, they may bypass standard user-based monitoring.

## Recommendation

- Deploy the detection logic to monitor GitHub audit logs for anomalous ASN usage by GitHub App tokens.
- Investigate alerts by comparing the source ASN and user agent against the historical egress profile of the affected bot.
- Verify the destination URLs of any newly created or modified webhooks.
- Review and restrict administrative permissions for GitHub Apps to the minimum necessary repositories.
- If a compromise is confirmed, rotate affected secrets and revoke the compromised installation token.
