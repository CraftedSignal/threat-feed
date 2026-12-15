---
brief_id: brief-2026-12-11-database-config-collection
event_id: brief-2026-12-11-database-config-collection
revision: 1
activity_at: "2026-12-11T18:36:41Z"
title: 'Linux: Database Configuration Collection via Find'
slug: 2026-12-database-config-collection
description: This rule identifies suspicious use of the find utility to locate and execute commands against database configuration files in common Linux directories, which may lead to the exposure of sensitive credentials.
date: "2026-12-11T18:36:41Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
tags:
  - credential-access
  - collection
  - discovery
  - linux
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552
    technique_name: Unsecured Credentials
    subtechnique_id: T1552.001
    subtechnique_name: Credentials In Files
    evidence: Identifies the find utility searching MySQL, Redis, or PostgreSQL configuration directories for configuration files and executing a command against each result.
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1005
    technique_name: Data from Local System
    evidence: Identifies the find utility searching MySQL, Redis, or PostgreSQL configuration directories for configuration files and executing a command against each result.
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1083
    technique_name: File and Directory Discovery
    evidence: Identifies the find utility searching MySQL, Redis, or PostgreSQL configuration directories for configuration files and executing a command against each result.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/credential_access_database_configuration_collection.toml
rules:
  - title: Database Configuration Collection via Find
    description: Identifies the find utility searching MySQL, Redis, or PostgreSQL configuration directories for configuration files and executing a command against each result.
    platform: sigma
    severity: medium
    data_sources:
      - process_creation
      - linux
rules_count: 1
---

## Overview

The Elastic detection rule identifies potential unauthorized access to database credentials or sensitive connection strings on Linux systems. It monitors for the find utility searching common configuration directories for MySQL, Redis, or PostgreSQL for configuration files and executing a command against each result.

## Attack Chain

- Credential Access: The activity targets sensitive configuration files that may contain credentials (T1552.001).
- Collection: The activity involves data collection from the local system (T1005).
- Discovery: The activity performs file and directory discovery (T1083).

## Impact

Unauthorized access to configuration files can expose credentials, connection strings, replication settings, and other sensitive information, facilitating further lateral movement or data exfiltration.

## Recommendation

- Deploy the detection logic to monitor for find executions targeting /etc/mysql, /etc/redis, and /etc/postgresql directories.
- Enable execve auditing (via Auditbeat or Auditd) to ensure process arguments are available for inspection.
- Investigate the process ancestry of triggered alerts to distinguish legitimate administrative tasks from potentially malicious discovery or collection activity.
- Rotate credentials found in accessed configuration files if unauthorized access is confirmed.
