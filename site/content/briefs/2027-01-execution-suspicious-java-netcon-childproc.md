---
brief_id: brief-2027-01-02-execution-suspicious-java-netcon-childproc
event_id: brief-2027-01-02-execution-suspicious-java-netcon-childproc
revision: 2
activity_at: "2027-01-02T06:19:48Z"
revision_history:
  - revision: 2
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:b6cf7853f27a6aa5a580545c8554d450129643238110da165433687bd8b66d41
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Elastic Detection Rule: Potential Java Service Exploitation via Suspicious Child Process'
slug: 2027-01-execution-suspicious-java-netcon-childproc
description: Elastic detection rule identifying a Java process that accepts an inbound network connection and subsequently spawns a suspicious child process such as a shell or interpreter, indicating potential remote code execution or deserialization exploitation against a Java service.
date: "2027-01-02T06:19:48Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2027-01-02T06:19:48Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Checked against official Elastic detection rule content and metadata.
tags:
  - 'Domain: Endpoint'
  - 'OS: Linux'
  - 'OS: macOS'
  - 'Use Case: Threat Detection'
  - 'Tactic: Execution'
  - 'Use Case: Vulnerability'
  - 'Data Source: Elastic Defend'
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.004
    subtechnique_name: Unix Shell
    evidence: Identifies a Java process that accepts an inbound network connection and then spawns a suspicious child process.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1203
    technique_name: Exploitation for Client Execution
    evidence: This may indicate exploitation of a Java service that runs attacker-controlled code, such as one that deserializes untrusted objects.
    confidence_band: med
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Identifies a Java process that accepts an inbound network connection and then spawns a suspicious child process.
    confidence_band: high
cves:
  - id: CVE-2021-45046
    epss: 0.99978
    kev: true
    kev_status: "true"
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/execution_suspicious_java_netcon_childproc.toml
  - https://www.lunasec.io/docs/blog/log4j-zero-day/
  - https://github.com/christophetd/log4shell-vulnerable-app
  - https://www.blackhat.com/docs/us-16/materials/us-16-Munoz-A-Journey-From-JNDI-LDAP-Manipulation-To-RCE.pdf
  - https://www.elastic.co/security-labs/detecting-log4j2-with-elastic-security
  - https://www.elastic.co/security-labs/analysis-of-log4shell-cve-2021-45046
  - https://archive.ph/Xowgn
rules:
  - title: Potential Java Service Exploitation via Suspicious Child Process
    description: Detects a Java process spawning a suspicious child process such as a shell, interpreter, or network utility (e.g., bash, sh, curl, wget), which may indicate remote code execution or exploitation of a Java vulnerability.
    platform: sigma
    severity: high
    tactics:
      - execution
      - initial_access
    techniques:
      - T1059
      - T1059.004
      - T1059.006
      - T1190
      - T1203
    data_sources:
      - process_creation
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy or review the Elastic detection rule for suspicious Java network connections and child processes in production environments.
      owner: Detection Engineering
      due: 24h
      evidence: Rule definition in elastic/detection-rules repository.
  hunt_leads:
    - lead: Hunt for Java processes accepting inbound network connections on service ports followed closely by the execution of shells, scripting interpreters, or network utility tools.
      technique_id: T1059
      data_needed:
        - Endpoint network connection and process creation telemetry from auditbeat or logs-endpoint
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: Identifies a Java process that accepts an inbound network connection and then spawns a suspicious child process.
  mitigation_plan:
    - priority: short_term
      action: Tune rule exclusions in local environments to prevent false positives from authorized administrative tools and maintenance scripts running under Java.
      owner: SOC
      addresses: Potential Java Service Exploitation via Suspicious Child Process rule
      evidence: False positive analysis notes in detection rule guidance.
  gaps:
    - Lack of environment-specific baselining for legitimate Java service child process execution.
---

## Overview

Elastic has updated a detection rule designed to identify potential remote code execution or deserialization exploitation against Java services. The rule uses Event Query Language (EQL) to correlate an inbound network connection accepted by a Java process on a service port below 49152 from an ephemeral source port, followed within a short time window by the spawning of a suspicious child process. Monitored child processes include shells, network utilities, and scripting interpreters such as sh, bash, dash, ksh, tcsh, zsh, ash, mksh, busybox, curl, wget, python, ruby, php, lua, socat, nc, ncat, netcat, nohup, setsid, disown, hostname, whoami, and id. The rule excludes known administrative or maintenance patterns such as Flutter tooling, Jira helper scripts, and basic bash probes.

## Attack Chain

- A Java service accepts an inbound network connection on a service port (below 49152) from an ephemeral source port.
- The Java process spawns a suspicious child process such as a shell, interpreter, or network utility within a short window following the connection.

## Impact

Successful exploitation of a vulnerable Java service accepting untrusted input or deserializing objects can lead to remote code execution under the privileges of the JVM process.

## Recommendation

- Review alerts generated by this detection rule to determine whether the child process execution aligns with expected maintenance, health checks, or administrative scripts.
- Inspect the parent Java process command line and working directory to identify the application accepting the connection and verify if it processes untrusted or serialized input.
- Isolate affected hosts and stop the Java listener if unauthorized child processes or follow-on activity indicate a successful compromise.
