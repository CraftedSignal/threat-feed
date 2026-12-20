---
brief_id: brief-2026-12-15-macos-security-authtrampoline
event_id: brief-2026-12-15-macos-security-authtrampoline
revision: 1
activity_at: "2026-12-15T17:36:44Z"
title: 'macOS: Execution with Explicit Credentials via Scripting'
slug: 2026-12-macos-security-authtrampoline
description: This rule identifies execution of the security_authtrampoline process by common scripting interpreters, a behavior that can indicate the use of explicit credentials to execute programs with root privileges via the Security.framework.
date: "2026-12-15T17:36:44Z"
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
  - 'Domain: Endpoint'
  - 'OS: macOS'
  - 'Use Case: Threat Detection'
  - 'Tactic: Execution'
  - 'Tactic: Privilege Escalation'
  - 'Data Source: Elastic Defend'
affected_os:
  - macos
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1548
    technique_name: Abuse Elevation Control Mechanism
    evidence: This occurs when programs use AuthorizationExecuteWithPrivileges from the Security.framework to run another program with root privileges.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Identifies execution of the security_authtrampoline process via a scripting interpreter.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/privilege_escalation_explicit_creds_via_scripting.toml
  - https://objectivebythesea.com/v2/talks/OBTS_v2_Thomas.pdf
  - https://www.manpagez.com/man/8/security_authtrampoline/
action_plan:
  hunt_leads:
    - lead: Search for process execution trees where interpreters like bash, python, or osascript spawn 'security_authtrampoline'. Such activity suggests an attempt to abuse scripting interpreters to facilitate elevated execution.
      technique_id: T1059
      data_needed:
        - process.name
        - process.parent.name
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: Identifies execution of the security_authtrampoline process via a scripting interpreter.
---

## Overview
The security_authtrampoline process is utilized by the Security.framework to execute programs with root privileges when an application calls AuthorizationExecuteWithPrivileges. Adversaries may exploit this mechanism by using explicit credentials to run unauthorized scripts through scripting interpreters, resulting in privilege escalation.

## Attack Chain
- An adversary invokes a common scripting interpreter (e.g., osascript, bash, python) to initiate a process.
- The interpreter executes the security_authtrampoline process, which facilitates elevated execution via AuthorizationExecuteWithPrivileges.

## Impact
This activity can lead to unauthorized script execution with root privileges, facilitating privilege escalation.

## Recommendation
- Verify the context of the scripting interpreter parent process to confirm it aligns with expected administrative activity.
- Investigate command-line arguments to identify the specific script or program being executed.
- Review user account activity and historical patterns to identify anomalies.
- If malicious activity is confirmed, isolate the affected system, terminate the process, and revoke compromised credentials.
