---
brief_id: brief-2026-12-11-mlflow-code-execution
event_id: brief-2026-12-11-mlflow-code-execution
revision: 1
activity_at: "2026-12-11T13:00:07Z"
title: 'MLflow: Remote arbitrary code execution'
slug: 2026-12-mlflow-code-execution
description: Multiple vulnerabilities in MLflow allow a remote, anonymous attacker to execute arbitrary code in the context of the affected process or current user.
date: "2026-12-11T13:00:07Z"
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
products:
  - MLflow
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in MLflow ausnutzen, um beliebigen Programmcode auszuführen im Kontext des betroffenen Prozesses oder des aktuellen Benutzers auszuführen.
    confidence_band: high
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5233
action_plan:
  hunt_leads:
    - lead: Identify child processes spawned by the MLflow service process that invoke command interpreters like bash, sh, cmd.exe, or powershell.exe, potentially indicating successful exploitation of RCE vulnerabilities.
      technique_id: T1059
      data_needed:
        - Process creation events including parent/child relationships and command-line arguments
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in MLflow ausnutzen, um beliebigen Programmcode auszuführen im Kontext des betroffenen Prozesses oder des aktuellen Benutzers auszuführen.
---

## Overview

Multiple vulnerabilities in MLflow can be exploited by a remote, anonymous attacker to execute arbitrary code. The code execution occurs within the context of the affected process or the current user. The source advisory does not provide specific CVE identifiers, affected version ranges, or remediation information.

## Impact

Successful exploitation allows a remote, anonymous attacker to execute arbitrary code with the privileges of the affected process or user.

## Recommendation

Monitor the BSI advisory portal for updates regarding affected versions or available patches.
