---
brief_id: brief-2026-12-03-pypi-devgating
event_id: brief-2026-12-03-pypi-devgating
revision: 1
activity_at: "2026-12-03T18:19:56Z"
title: PyPI Supply Chain Attack via DevGating Technique
slug: 2026-12-pypi-devgating
description: Since September 2026, malicious actors have targeted the PyPI repository with a supply chain technique dubbed DevGating, which splits malicious payloads across multiple packages and uses local Python dependencies as decryption keys to evade security analysis.
date: "2026-12-03T18:19:56Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Content verified against the provided source article.
tags:
  - supply-chain
  - malware
  - python
  - pypi
products:
  - basic-crypt
  - colook
  - confext
  - mailreader
  - pafer
  - pafex
  - resion
  - webreader
product_versions:
  - product: basic-crypt
    range: 1.5.2, 1.5.3
  - product: colook
    range: 1.1.3
  - product: confext
    range: 0.7.2
  - product: mailreader
    range: 2.7.1, 2.7.2
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1195
    technique_name: Supply Chain Compromise
    subtechnique_id: T1195.002
    subtechnique_name: Compromise Software Supply Chain
    evidence: An active and evolving campaign targeting the Python Package Index (PyPI) repository has been found to employ a novel technique dubbed DevGating.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.006
    subtechnique_name: Python
    evidence: The end goal of the attack is to execute Python directly from memory on Linux.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1547
    technique_name: Boot or Logon Autostart Execution
    subtechnique_id: T1547.001
    subtechnique_name: Registry Run Keys / Startup Folder
    evidence: Once activated, it establishes persistence by means of a .pth file that ensures it runs automatically when the interpreter starts.
    confidence_band: high
references:
  - https://thehackernews.com/2026/12/8-malicious-pypi-packages-use-python.html
iocs:
  - type: domain
    value: npoint.io
ioc_counts:
  domain: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Security Engineering
  immediate_actions:
    - action: Audit Python dependency requirements to identify the presence of 'mailreader', 'confext', 'webreader', 'pafer', 'resion', 'pafex', 'colook', or 'basic-crypt'.
      owner: Security Engineering
      due: 24h
      evidence: The identified packages were confirmed malicious by the source.
  hunt_leads:
    - lead: Monitor for unexpected creation or modification of .pth files in Python site-packages directories.
      technique_id: T1547.001
      data_needed:
        - File system monitoring events for file writes in site-packages.
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Once activated, it establishes persistence by means of a .pth file that ensures it runs automatically when the interpreter starts.
---

## Overview

Starting September 25, 2026, an evolving supply chain campaign has targeted Python developers via the PyPI repository. The campaign employs a technique called DevGating, where malicious functionality is split between two separate packages published by different accounts. This strategy ensures that static analysis or sandbox detonation of a single package fails to trigger alerts, as the malicious payload remains encrypted and dormant until both dependencies are loaded in a real-world environment. The malware identifies the victim's machine by checking for specific loaded dependencies, such as 'requests', which it then uses to derive a decryption key.

## Attack Chain

1. Initial Access: Developer searches for and installs generic utility packages (e.g., mailreader, confext, webreader, pafer, resion, pafex, colook, basic-crypt) from PyPI.
2. Evasion: Malicious components remain dormant in a benign-looking configuration file (e.g., default.config) and unpickled code within helper packages.
3. Trigger: The malware confirms it is running on a target environment by detecting loaded dependencies like 'requests' or 'urllib3'.
4. Decryption: The malware uses the environment's dependency fingerprint to derive a decryption key, unlocking the malicious payload.
5. Persistence: The malware writes a .pth file to the Python environment to ensure execution on every interpreter start.
6. Exfiltration/Execution: The malware executes code directly from memory on Linux and fetches further instructions from npoint.io.

## Impact

Observed impacts include unauthorized remote code execution, installation of remote access trojans, and credential theft. The malware is designed to operate on Linux environments, with persistence that survives even if the original packages are uninstalled.
