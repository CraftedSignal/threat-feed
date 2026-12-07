---
brief_id: brief-2026-12-07-linux-base64-pipe-execution
event_id: brief-2026-12-07-linux-base64-pipe-execution
revision: 1
activity_at: "2026-12-07T03:03:55Z"
title: Linux Base64 Encoded Pipe to Shell
slug: 2026-12-linux-base64-pipe-execution
description: This detection logic identifies process command lines that use base64-encoded input piped to a shell for execution.
date: "2026-12-07T03:03:55Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "3"
  likelihood: likely
tags:
  - attack.stealth
  - attack.t1140
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1140
    technique_name: Deobfuscate/Decode Files or Information
    evidence: Detects suspicious process command line that uses base64 encoded input for execution with a shell.
    confidence_band: high
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/linux/process_creation/proc_creation_lnx_base64_execution.yml
  - https://github.com/arget13/DDexec
  - https://www.mandiant.com/resources/blog/barracuda-esg-exploited-globally
rules:
  - title: Linux Base64 Encoded Pipe to Shell
    description: Detects suspicious process command line that uses base64 encoded input for execution with a shell
    platform: sigma
    severity: medium
    tactics:
      - stealth
    techniques:
      - T1140
    data_sources:
      - process_creation
      - linux
rules_count: 1
---

## Overview

The Sigma rule detects suspicious process command lines on Linux systems that use base64-encoded input piped to a shell interpreter (bash or sh) for execution.

## Attack Chain

- Tactic: Defense Evasion
- Technique: Deobfuscate/Decode Files or Information (T1140)

## Impact

Execution of base64-encoded commands allows for the execution of code in memory, potentially facilitating fileless execution or obfuscating malicious activity.

## Recommendation

Deploy the Sigma rule to monitor process creation events for the specified command-line patterns. Investigate alerts by reviewing the parent process and the contents of the piped input.
