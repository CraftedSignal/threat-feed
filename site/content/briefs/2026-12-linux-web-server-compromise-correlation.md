---
brief_id: brief-2026-12-02-linux-web-server-compromise-correlation
event_id: brief-2026-12-02-linux-web-server-compromise-correlation
revision: 1
activity_at: "2026-12-02T11:02:37Z"
title: 'Linux: Potential Web Server Compromise Detection via Alert Correlation'
slug: 2026-12-linux-web-server-compromise-correlation
description: This higher-order detection rule identifies potential web server compromises on Linux by correlating multiple suspicious process and file activity alerts within a 10-minute window.
date: "2026-12-02T11:02:37Z"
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
  validation_status: Requires validation against specific production Linux web server environments to tune out noise from legitimate automated maintenance tasks.
tags:
  - linux
  - web-server
  - threat-detection
  - web-shell
  - esql
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Identifies a potential web server compromise by correlating multiple suspicious or unusual process-execution alerts.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.004
    subtechnique_name: Unix Shell
    evidence: Look for shells, interpreters, downloaders, encoded commands... around the correlation window.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1505
    technique_name: Server Software Component
    subtechnique_id: T1505.003
    subtechnique_name: Web Shell
    evidence: Inspect the file paths... for web shells, scripts, payloads, or unauthorized application changes.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/initial_access_potential_web_server_compromise_from_multiple_alerts.toml
  - https://www.elastic.co/docs/solutions/security/detect-and-alert/about-building-block-rules
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Enable the five underlying source rules (Suspicious Child/Command Execution, Unusual Child/Command Execution, Unusual File Creation) to feed the correlation logic.
      owner: Detection Engineering
      due: 48h
      evidence: The rule requires alert data from Elastic Security and process and file events from Elastic Defend.
  hunt_leads:
    - lead: Review web server process trees for unusual child processes or shells launched from common web service user contexts (e.g., www-data, apache, nginx).
      technique_id: T1059.004
      data_needed:
        - Process creation logs
        - Parent process command line
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Examine the process command lines, executables, parents, users, and process trees. Look for shells, interpreters, downloaders, encoded commands.
  mitigation_plan:
    - priority: short_term
      action: Baseline expected web application behavior including common administrative utilities and file-creation patterns to minimize false positives.
      owner: SOC
      addresses: False positive alerts
      evidence: Determine whether the web application legitimately invokes operating-system utilities or creates uncommon files in response to user actions.
---

## Overview

This higher-order detection rule leverages a weighted scoring model to identify suspicious activity associated with web server compromise on Linux hosts. It correlates alerts from five distinct source rules within a 10-minute period: "Suspicious Child Execution via Web Server," "Suspicious Command Execution via Web Server," "Unusual Child Execution via Web Server," "Unusual Command Execution via Web Server," and "Unusual File Creation via Web Server."

The correlation model assigns points to individual events (3 points for suspicious execution, 2 for unusual execution, and 1 for unusual file creation) and triggers when a host exceeds a total score of 6, with at least three source alerts and at least two process-execution events identified.

## Impact

Successful triggering of this rule indicates likely malicious activity, such as web shell deployment, remote command execution, or post-exploitation activity, which may lead to unauthorized system access, persistence, or data theft.

## Recommendation

- Deploy the provided correlation rule to your SIEM to monitor Linux endpoints for clustered suspicious activity.
- Investigate correlation alerts by analyzing the process tree, command lines, and file paths surfaced in the rule's output to identify potential web shells or malicious scripts.
- Cross-reference activity with web server access, error, and WAF logs to identify the initial request, source IP, or URI that served as the entry point.
- If unauthorized activity is confirmed, isolate the host, terminate attacker-controlled processes, and restore the service from a known-good baseline while rotating application and service credentials.
