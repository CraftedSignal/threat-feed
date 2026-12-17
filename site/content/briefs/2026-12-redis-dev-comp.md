---
brief_id: brief-2026-12-16-redis-dev-comp
event_id: brief-2026-12-16-redis-dev-comp
revision: 1
activity_at: "2026-12-16T17:54:37Z"
title: 'Redis: Developer account compromise and malicious repository injection'
slug: 2026-12-redis-dev-comp
description: On December 14, 2026, an attacker compromised two Redis developer accounts and injected malicious workflows into multiple official repositories.
date: "2026-12-16T17:54:37Z"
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
vendors:
  - Redis
products:
  - jsonpath_rs
  - memtier_benchmark
  - Redis Cloud Terraform provider
  - RediSearch
  - RedisJSON
  - RedisTimeSeries
mitre_ttps:
  - tactic_id: TA0042
    tactic_name: Resource Development
    technique_id: T1195
    technique_name: Supply Chain Compromise
    evidence: An attacker compromised the accounts of two Redis developers and pushed malicious workflows into several repositories of the publisher.
references:
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1740/
  - https://www.aikido.dev/blog/redis-github-accounts-compromised
  - https://redis.io/fr/
action_plan:
  hunt_leads:
    - lead: Identify and audit all software deployments or package updates originating from Redis repositories (RediSearch, RedisJSON, RedisTimeSeries, and terraform-provider-rediscloud) performed on or after December 14, 2026. Review CI/CD pipeline execution logs for unauthorized workflow modifications or commits linked to the compromised developer accounts.
      technique_id: T1195
      data_needed:
        - CI/CD pipeline execution logs
        - Source code repository audit logs
        - Software inventory logs
        - Deployment artifact metadata
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An attacker compromised the accounts of two Redis developers and pushed malicious workflows into several repositories of the publisher, including RediSearch, RedisJSON, RedisTimeSeries, and the Redis Cloud Terraform provider.
---

## Overview
On December 14, 2026, an attacker compromised two Redis developer accounts and pushed malicious workflows into several repositories, including RediSearch, RedisJSON, RedisTimeSeries, and the Redis Cloud Terraform provider. Redis has not yet determined the full extent of potentially exposed secrets.

## Attack Chain
An attacker gained unauthorized access to two Redis developer accounts, which was leveraged to inject malicious workflows into repositories managed by the publisher.

## Impact
The compromise of developer accounts may have allowed the attacker to introduce malicious code into official build artifacts. Users are advised that Redis projects and associated tools updated on or after December 14, 2026, are potentially affected.

## Recommendation
- Suspend automatic updates for Redis packages and lock them to versions released prior to December 14, 2026.
- Conduct an inventory of all installed Redis packages to identify any changes made since December 14, 2026.
- Verify commits, tags, and logs of new versions for unauthorized modifications.
- Preserve deployment artifacts and logs to facilitate forensic review and potential restoration to a known-good state.
