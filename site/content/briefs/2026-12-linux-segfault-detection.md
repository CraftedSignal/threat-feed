---
brief_id: brief-2026-12-11-linux-segfault-detection
event_id: brief-2026-12-11-linux-segfault-detection
revision: 1
activity_at: "2026-12-11T12:35:05Z"
title: Segfault from Sensitive Process Detected
slug: 2026-12-linux-segfault-detection
description: This rule monitors Linux kernel logs for segmentation fault messages from sensitive services, which may indicate memory corruption or exploit attempts.
date: "2026-12-11T12:35:05Z"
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
  - 'OS: Linux'
  - 'Use Case: Threat Detection'
  - 'Tactic: Credential Access'
  - 'Tactic: Execution'
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1003
    technique_name: OS Credential Dumping
    evidence: An attacker might feed a crafted request to sshd, sudo, pkexec, or a web daemon to trigger a crash while exploiting a buffer overflow or forcing a malicious library load to gain code execution or access secrets.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1212
    technique_name: Exploitation for Credential Access
    evidence: An attacker might feed a crafted request to sshd, sudo, pkexec, or a web daemon to trigger a crash while exploiting a buffer overflow or forcing a malicious library load to gain code execution or access secrets.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1203
    technique_name: Exploitation for Client Execution
    evidence: An attacker might feed a crafted request to sshd, sudo, pkexec, or a web daemon to trigger a crash while exploiting a buffer overflow or forcing a malicious library load to gain code execution or access secrets.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/credential_access_segfault_from_sensitive_process.toml
rules:
  - title: Segfault from Sensitive Process Detected
    description: Monitors kernel logs for segfault messages from sensitive processes.
    platform: sigma
    severity: medium
    tactics:
      - credential_access
      - execution
    data_sources:
      - process_creation
      - linux
rules_count: 1
---

## Overview
This rule monitors Linux kernel logs for segmentation faults originating from a defined list of sensitive services and authentication-related processes. A segmentation fault occurs when a program attempts to access an unauthorized memory location, leading to termination. Such events can indicate attempts to exploit buffer overflows, inject shared objects, or leverage other vulnerabilities to gain code execution or disrupt operation.

## Attack Chain
An attacker may provide crafted requests to services such as sshd, sudo, pkexec, or web daemons to trigger a crash. This behavior may be associated with memory corruption or malicious library loading to gain code execution or access secrets.

## Impact
Unexpected crashes in sensitive processes can signify memory corruption, successful exploitation, or deliberate disruption of privileged execution and credential handling.

## Recommendation
Investigate by correlating crash timestamps with application, authentication, and reverse-proxy logs plus inbound connections. Collect core dumps, journald entries, and kernel messages to extract faulting addresses and stack traces. Check for recent changes to executables or loaded libraries. If the crash is linked to suspicious activity, isolate the host, stop the service, and investigate for potential privilege escalation or credential access.
