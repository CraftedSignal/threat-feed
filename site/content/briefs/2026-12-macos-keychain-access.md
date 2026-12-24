---
brief_id: brief-2026-12-15-macos-keychain-access
event_id: brief-2026-12-15-macos-keychain-access
revision: 1
activity_at: "2026-12-15T17:34:26Z"
title: 'macOS: Credential access via untrusted keychain interaction'
slug: 2026-12-macos-keychain-access
description: This detection rule identifies potential credential theft on macOS systems by monitoring for unsigned or untrusted processes interacting with keychain files.
date: "2026-12-15T17:34:26Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
tags:
  - macos
  - credential-access
  - threat-detection
affected_os:
  - macOS
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1555
    technique_name: Credentials from Password Stores
    subtechnique_id: T1555.001
    subtechnique_name: Keychain
    evidence: Adversaries may collect the keychain storage data from a system to acquire credentials.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/credential_access_credentials_keychains.toml
  - https://objective-see.com/blog/blog_0x25.html
  - https://securelist.com/calisto-trojan-for-macos/86543/
action_plan:
  hunt_leads:
    - lead: Identify processes interacting with keychain files (e.g., login.keychain-db) that lack a valid code signature or are common shell utilities (bash, sh, zsh, osascript, cat, echo, cp) initiated by an untrusted parent process.
      technique_id: T1555
      data_needed:
        - process_name
        - process_path
        - process_signature_status
        - parent_process_name
        - file_path_accessed
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Adversaries may collect the keychain storage data from a system to acquire credentials.
---

## Overview
Adversaries may collect keychain storage data from a macOS system to acquire credentials. This detection rule identifies suspicious access attempts by monitoring process activities related to keychain directories (such as login.keychain-db) when initiated by unsigned or untrusted processes, or by common shell-based processes with untrusted parent processes.

## Attack Chain
The rule detects when a process starts and interacts with keychain-related paths while failing to meet specific code signing trust requirements, or when specific common utilities (bash, sh, zsh, osascript, cat, echo, cp) interact with keychains under an untrusted parent process.

## Impact
Successful exploitation may lead to the unauthorized extraction of credentials, potentially compromising user accounts and system integrity.

## Recommendation
Deploy the provided detection logic to monitor for unauthorized keychain interaction. Review alerts for activity from known legitimate administrative or security applications (such as Microsoft Defender, JumpCloud, or Jamf) and tune exclusion lists accordingly. In the event of confirmed unauthorized access, isolate the affected host and rotate stored credentials.
