---
brief_id: brief-2026-12-16-linux-memfd-execution
event_id: brief-2026-12-16-linux-memfd-execution
revision: 1
activity_at: "2026-12-16T18:22:36Z"
title: 'Linux: Potential fileless execution via memory file descriptors'
slug: 2026-12-linux-memfd-execution
description: This rule detects interpreter processes leveraging memfd_create to run code directly from memory, a technique used to evade file-based detection.
date: "2026-12-16T18:22:36Z"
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
  validation_status: Detection logic provided as EQL, validated by Elastic production standards.
tags:
  - defense-evasion
  - execution
  - linux
  - endpoint
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1055
    technique_name: Process Injection
    subtechnique_id: T1055.009
    subtechnique_name: Proc Memory
    evidence: Detects interpreter processes that invoke memfd_create while running inline code or scripts from suspicious paths.
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1620
    technique_name: Reflective Code Loading
    evidence: Attackers can use memory-backed execution to run payloads without a conventional file on disk and evade file-based defenses.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.006
    subtechnique_name: Python
    evidence: Detects interpreter processes that invoke memfd_create while running inline code or scripts from suspicious paths.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1106
    technique_name: Native API
    evidence: Linux processes can use memfd_create to create anonymous files in memory.
    confidence_band: high
references:
  - https://man7.org/linux/man-pages/man2/memfd_create.2.html
  - https://www.elastic.co/security-labs/threat-command/memfd-create-linux-fileless-execution
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_fileless_execution_via_memfd_by_interpreter.toml
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy and tune the Elastic EQL rule in the production environment.
      owner: Detection Engineering
      due: 48h
      evidence: Rule is tagged as maturity=production in source metadata.
  hunt_leads:
    - lead: Investigate processes invoking memfd_create that do not match known application baselines.
      technique_id: T1620
      data_needed:
        - Linux process audit logs including syscall monitoring for memfd_create
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Linux processes can use memfd_create to create anonymous files in memory.
---

## Overview

Linux processes can use the memfd_create system call to create anonymous files in memory. This functionality allows attackers to execute payloads entirely in memory without creating files on disk, effectively bypassing traditional file-based security controls. This detection identifies common scripting interpreters (Python, Perl, Ruby, Lua, Node.js, and PHP) that invoke memfd_create while executing inline scripts or accessing code from suspicious paths.

## Attack Chain

- The attacker delivers a payload or script to the target system.
- The attacker invokes a supported interpreter (e.g., python, node) to execute the payload.
- The interpreter process calls the memfd_create system call to allocate anonymous memory.
- The payload is loaded into the anonymous memory handle.
- The interpreter executes the code from the memory file descriptor.

## Impact

Fileless execution allows attackers to run malicious code in a way that is difficult to detect using standard file scanning or disk-based forensics, potentially facilitating long-term persistence and stealthy operation.

## Recommendation

- Deploy the provided EQL rule to your Elastic Security environment to monitor for suspicious memfd_create activity.
- Investigate flagged events by reviewing process ancestry, command-line arguments, and the source of inline scripts.
- Audit legitimate use of memfd_create in your environment (e.g., language runtimes, observability agents, container tools) and update the exclusion filters accordingly.
- If a process is confirmed malicious, isolate the host and perform a memory dump to recover the payload before termination.
