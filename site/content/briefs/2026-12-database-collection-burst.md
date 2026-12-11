---
brief_id: brief-2026-12-11-database-collection-burst
event_id: brief-2026-12-11-database-collection-burst
revision: 1
activity_at: "2026-12-11T12:41:33Z"
title: Database Collection via Command Line Burst
slug: 2026-12-database-collection-burst
description: This rule detects potential database collection activity by identifying three or more distinct command-line executions using common database clients from the same parent process within a five-minute window.
date: "2026-12-11T12:41:33Z"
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
  likelihood: likely
tags:
  - collection
  - endpoint
  - linux
  - macos
  - windows
affected_os:
  - Linux
  - macOS
  - Windows
mitre_ttps:
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1119
    technique_name: Automated Collection
    evidence: Attackers may use database utilities to enumerate schemas, search for credentials or other sensitive data, and collect database contents for exfiltration.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/collection_database_command_line_utility_burst.toml
rules:
  - title: Potential Database Collection via Command Line Burst
    description: Detects three or more distinct command lines executed with the same database client from the same parent process within five minutes.
    platform: sigma
    severity: medium
    tactics:
      - collection
    techniques:
      - T1119
    data_sources:
      - process_creation
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  hunt_leads:
    - lead: Investigate non-standard parent processes spawning database clients in high volumes.
      technique_id: T1213.006
      data_needed:
        - Endpoint process creation telemetry
        - Parent process command lines
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Examine Esql.process_parent_executable_values and Esql.process_parent_command_line_values to determine whether a shell, web application, script, remote-management process, or approved backup platform initiated the activity.
---

## Overview

Attackers may use native database command-line utilities to enumerate schemas, search for credentials, or collect database contents for exfiltration. This rule identifies high-frequency, distinct command-line executions using common database clients (e.g., psql, mysql, mongosh, sqlcmd) from the same parent process. Grouping by host, user, and parent process helps distinguish this behavior from legitimate, stable application or administrative activity.

## Impact

Unauthorized use of database utilities can lead to data exposure, credential harvesting from configuration tables, and large-scale data exfiltration. 

## Recommendation

- Deploy the provided detection logic to monitor for bursts of distinct database command executions.
- Investigate alerts by reviewing the parent process lineage to differentiate between authorized administrative scripts, deployment tools, and malicious activity.
- Correlate flagged events with database audit logs to identify the authenticated principal and the specific queries executed.
- Validate that legitimate administrative, backup, and health-check workflows are not triggering false positives before scoping exceptions.
