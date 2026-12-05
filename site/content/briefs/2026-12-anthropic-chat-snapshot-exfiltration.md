---
brief_id: brief-2026-12-05-anthropic-chat-snapshot-exfiltration
event_id: brief-2026-12-05-anthropic-chat-snapshot-exfiltration
revision: 1
activity_at: "2026-12-05T01:52:06Z"
title: 'Anthropic Claude: Excessive chat snapshot creation detection'
slug: 2026-12-anthropic-chat-snapshot-exfiltration
description: This detection rule identifies potential data exfiltration by monitoring for an unusually high volume of Claude chat snapshot creation events by a single user within a 24-hour window.
date: "2026-12-05T01:52:06Z"
lastmod: "2026-12-05T01:52:44Z"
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
  validation_status: Detection rule logic verified against provided ES|QL query.
tags:
  - GenAI
  - Anthropic
  - Exfiltration
  - UEBA
vendors:
  - Anthropic
products:
  - Claude
mitre_ttps:
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1567
    technique_name: Exfiltration Over Web Service
    evidence: Sustained creation volume can indicate staging of organizational chat data for exfiltration via Anthropic's web service or automated bulk export of sensitive prompts and responses.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1136
    technique_name: Create Account
    subtechnique_id: T1136.003
    subtechnique_name: Cloud Account
    evidence: An adversary who compromises an administrator or admin API key can invite a mailbox they control and accept the invite to gain durable access.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/anthropic/exfiltration_anthropic_excessive_chat_snapshot_creation.toml
  - https://platform.claude.com/docs/en/api/compliance/activities/list
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/anthropic/persistence_anthropic_organization_user_invite_sent.toml
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
    - Identity and Access Management
  immediate_actions:
    - action: Deploy the ES|QL detection rule in the Elastic stack to alert on users exceeding 10 chat snapshots per 24 hours.
      owner: Detection Engineering
      due: 48h
      evidence: Detection rule 0cd6c462-28eb-482a-b445-9ced6a034b49
    - action: Baseline expected organization invite activity to identify outliers in invitee domains or actor sources
      owner: SOC
      due: 48h
      evidence: Audit events do not include the org's verified domain list - domain judgment is triage's job.
  hunt_leads:
    - lead: Investigate users with high volumes of chat snapshots for evidence of automated bulk export or exfiltration staging.
      technique_id: T1567
      data_needed:
        - Anthropic audit logs
        - source.ip
        - user_agent.original
        - organization.id
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Escalate when scripting UA, concurrent file uploads / public artifact sharing / data exports / chat deletions appear.
    - lead: Monitor Anthropic audit logs for org_user_invite_sent events where the actor is an API key
      technique_id: T1136.003
      data_needed:
        - anthropic.audit.actor.admin_api_key_id
        - user.target.email
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: 'Branch actor: user_actor (email/IP/UA) vs admin_api_key_actor (anthropic.audit.actor.admin_api_key_id in inventory?).'
  mitigation_plan:
    - priority: immediate
      action: Delete or revoke unauthorized pending invites and remove corresponding users if acceptance has occurred
      owner: Identity and Access Management
      addresses: Unauthorized user invitations
      evidence: 'On unauthorized invite: delete/revoke the pending invite (and remove the user if already accepted), review other IAM changes by the same actor.'
updates:
  - at: "2026-12-05T01:52:44Z"
    level: L1
    summary: added coverage for Claude
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/anthropic/persistence_anthropic_organization_user_invite_sent.toml
---

## Overview

The Elastic detection rule 'Anthropic Excessive Chat Snapshot Creation' (rule ID 0cd6c462-28eb-482a-b445-9ced6a034b49) monitors for sustained high-volume creation of chat snapshots within the Anthropic Claude platform. A chat snapshot packages conversation data into a shareable format; while used for legitimate handoffs or archival, anomalous volume may indicate an actor staging organizational chat data for exfiltration or automated bulk export.

## Impact

Potential staging of sensitive prompts and responses for unauthorized export or exfiltration via the web service.

## Recommendation

- Deploy the provided ES|QL rule to the Elastic stack (v9.4.0 or later) to identify users exceeding the 10-snapshot-per-24-hour threshold.
- During triage, correlate events with suspicious user-agent strings, concurrent file uploads, public artifact sharing, or chat deletions.
- Differentiate malicious staging from legitimate archival and compliance automation by reviewing snapshot IDs and spanning across distinct chat sessions.
- Revoke sessions and restrict export policies if unauthorized staging is confirmed.
