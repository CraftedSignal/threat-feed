---
brief_id: brief-2026-12-23-openclaw-cron-payload-ghsa-8xxh-v4vc-qvm4
event_id: brief-2026-12-23-openclaw-cron-payload-ghsa-8xxh-v4vc-qvm4
revision: 1
activity_at: "2026-12-23T00:18:08Z"
title: 'OpenClaw: Cron tool command injection (CVE-2026-100580)'
slug: 2026-12-openclaw-cron-payload-ghsa-8xxh-v4vc-qvm4
description: OpenClaw versions before 2026.7.1 improperly handle case sensitivity in the model-facing cron tool, allowing a mixed-case payload to bypass shell-execution guards and enable unauthorized persistent cron job creation.
date: "2026-12-23T00:18:08Z"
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
cpes:
  - cpe:2.3:a:openclaw:openclaw:*:*:*:*:*:npm:*:*
vendors:
  - OpenClaw
products:
  - OpenClaw
product_versions:
  - product: OpenClaw
    range: < 2026.7.1
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1053.003
    technique_name: Cron
    evidence: An actor able to steer a tool-enabled agent can therefore create a persistent cron job that executes attacker-selected commands.
cves:
  - id: CVE-2026-100580
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-8xxh-v4vc-qvm4
  - https://cveawg.mitre.org/api/cve/CVE-2026-100580
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify and inspect cron jobs created or modified via the OpenClaw agent's 'cron' tool by searching for mixed-case command strings in task definitions that may have bypassed shell-execution guards.
      technique_id: T1053.003
      data_needed:
        - cron job scheduling logs
        - OpenClaw agent task history logs
        - scheduled job configuration files
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An actor able to steer a tool-enabled agent can therefore create a persistent cron job that executes attacker-selected commands, leveraging mixed-case payloads to pass the agent-facing shell-execution guard.
  mitigation_plan:
    - priority: immediate
      action: Upgrade openclaw to 2026.7.1 or later
      addresses: CVE-2026-100580
    - priority: immediate
      action: Remove the cron tool from agents exposed to lower-trust content
      addresses: CVE-2026-100580
---

## Overview
OpenClaw (npm package 'openclaw') versions before 2026.7.1 contain a vulnerability in the model-facing cron tool. A mixed-case payload kind can pass the agent-facing shell-execution guard and subsequently normalize into a command job. This issue is specific to cron jobs created or edited through the model-facing cron tool; direct CLI and authorized Gateway scheduling surfaces remain trusted operator controls.

## Impact
An actor able to steer a tool-enabled agent can create a persistent cron job that executes attacker-selected commands with the privileges of the OpenClaw process user. This allows access to host files and credentials, as well as potential disruption to scheduled service availability.

## Recommendation
Upgrade to openclaw 2026.7.1 or later. Before upgrading, it is recommended to remove the 'cron' tool from agents exposed to lower-trust content and inspect existing scheduled jobs for command payloads.
