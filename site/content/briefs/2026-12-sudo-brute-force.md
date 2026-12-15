---
brief_id: brief-2026-12-11-sudo-brute-force
event_id: brief-2026-12-11-sudo-brute-force
revision: 1
activity_at: "2026-12-11T18:36:33Z"
title: 'Sudo: Credential cache resetting and brute force detection'
slug: 2026-12-sudo-brute-force
description: This detection rule identifies repeated credential-cache invalidation and automated password submission to sudo, which may indicate an adversary attempting to brute force or validate captured passwords for privilege escalation.
date: "2026-12-11T18:36:33Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic sourced from official Elastic rule
tags:
  - credential-access
  - privilege-escalation
  - linux
  - macos
affected_os:
  - Linux
  - macOS
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1110
    technique_name: Brute Force
    subtechnique_id: T1110.001
    subtechnique_name: Password Guessing
    evidence: Adversaries may invalidate cached credentials before repeatedly supplying passwords to guess credentials or validate a captured password.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1548
    technique_name: Abuse Elevation Control Mechanism
    subtechnique_id: T1548.003
    subtechnique_name: Sudo and Sudo Caching
    evidence: Adversaries may invalidate cached credentials before repeatedly supplying passwords to guess credentials or validate a captured password.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/credential_access_sudo_brute_force.toml
  - https://www.sudo.ws/docs/man/sudo.man/
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy and tune the Elastic sudo credential brute force rule in the production SIEM
      owner: Detection Engineering
      due: 48h
      evidence: Rule provides a behavioral signature for automated sudo credential attempts.
  hunt_leads:
    - lead: Investigate parent process ancestry of sudo executions that use both password-via-stdin and cache-reset flags
      technique_id: T1548.003
      data_needed:
        - Process creation logs (Image, ParentImage, CommandLine, User, Hostname)
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Source identifies parent process as the primary indicator for sudo credential abuse.
---

## Overview

Adversaries may attempt to bypass sudo credential caching by repeatedly invalidating the cache and submitting passwords via standard input. This behavior is often part of a brute force effort to guess or validate credentials to achieve privilege escalation.

## Detection Logic

The rule monitors process execution events for `sudo` and flags activity where the same parent process performs at least three cache resets (using flags such as `-k`, `-K`, `--reset-timestamp`, or `--remove-timestamp`) and at least three password submissions (using `-S` or `--stdin`) within a 9-minute window. Combined short-option forms like `-Sk` are also included.

## Recommendation

- Deploy the detection for sudo credential abuse to identify unauthorized attempts.
- Investigate `process.command_line` and `user.name` values for the parent process identified by the rule.
- Verify if the identified parent process belongs to authorized automation or administrative scripts before taking remediation actions.
- If unauthorized, isolate the host and review `sudoers` configuration and authentication logs.
