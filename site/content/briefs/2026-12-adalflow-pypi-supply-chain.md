---
brief_id: brief-2026-12-28-adalflow-pypi-supply-chain
event_id: brief-2026-12-28-adalflow-pypi-supply-chain
revision: 1
activity_at: "2026-12-28T17:01:14Z"
title: 'AdalFlow Python library: PyPI supply chain compromise and credential theft'
slug: 2026-12-adalflow-pypi-supply-chain
description: Unknown actors pushed nine malicious versions of the AdalFlow Python library to PyPI, containing a multi-stage stealer that targets developer secrets and establishes persistent access.
date: "2026-12-28T17:01:14Z"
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
  validation_status: Content verified against provided source
tags:
  - supply-chain
  - malware
  - credential-theft
  - python
vendors:
  - SylphAI
products:
  - adalflow (1.1.5 - 1.1.13)
  - adalflow-common
  - adalflow-runtime
product_versions:
  - product: adalflow-common
    range: 0.1798155361.0
  - product: adalflow-runtime
    range: 0.499485.0, 0.499486.0, 0.1798150875.0, 0.1798153140.0, 0.1798153224.0, 0.1798153762.0, 0.1798154024.0
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1195.002
    technique_name: Compromise Software Supply Chain
    subtechnique_name: Compromise Software Dependencies
    evidence: Unknown threat actors managed to push nine malicious versions of a Python library named adalflow over a span of two hours to push a credential stealer.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059.001
    technique_name: PowerShell
    subtechnique_name: PowerShell
    evidence: The malicious code is triggered when any one of the malicious versions is imported using 'import adalflow.' This causes a second-stage Python payload to download and execute on the host.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1547.001
    technique_name: Registry Run Keys / Startup Folder
    subtechnique_name: Registry Run Keys / Startup Folder
    evidence: It installs and starts a systemd service named dbus-session-helper, adds /etc/cron.d/dbus-session-helper that runs every two minutes, appends a pam_exec.so line to PAM session files so hook.sh runs when sessions open.
    confidence_band: high
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1005
    technique_name: Data from Local System
    evidence: The payload is a stealer that collects the following details and exfiltrates them... Cloud, Git, SSH, and package registry credentials.
    confidence_band: high
references:
  - https://thehackernews.com/2026/12/nine-backdoored-adalflow-releases-on.html
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Audit endpoints for adalflow package installations and identify imports of versions 1.1.5-1.1.13
      owner: SOC
      due: 24h
      evidence: Users who have the package installed are advised to check for installs of adalflow 1.1.5 to 1.1.13 after 9:48 p.m. on December 24, 2026.
    - action: Isolate compromised hosts and rotate all exposed credentials
      owner: IT Operations
      due: 24h
      evidence: If compromise is detected, isolate hosts that have imported an affected version... and rotate every credential that could be reached from a clean machine.
  hunt_leads:
    - lead: Identify persistence via .pth files in Python site-packages
      data_needed:
        - File system monitoring events for file creation in Python site-packages
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: It installs and starts a systemd service... and install persistence by writing a file named "zzzz_adlrt.pth" to the "site-packages" path
  mitigation_plan:
    - priority: immediate
      action: Pin AdalFlow package to version 1.1.4
      owner: IT Operations
      addresses: adalflow package supply chain compromise
      evidence: The last clean version is 1.1.4... pin adalflow to version 1.1.4
---

## Overview
Between December 24, 2026, and the date of discovery, nine malicious versions (1.1.5 through 1.1.13) of the AdalFlow Python library were uploaded to the PyPI registry. The malicious code is triggered upon package import, initiating a secondary payload download from attacker-controlled infrastructure. If direct C2 connections fail, the malware falls back to extracting an encoded payload embedded within the package's PyPI description via the PyPI JSON API.

## Attack Chain
1. Initial Access: Malicious library versions are uploaded to PyPI, impersonating or hijacking the package name.
2. Execution: The victim installs and imports the malicious library, triggering immediate execution of a loader.
3. C2/Payload Retrieval: The loader attempts to connect to external infrastructure or retrieves an encoded payload from the package's PyPI JSON description.
4. Collection: The malware scrapes sensitive developer secrets including environment variables, cloud/Git credentials, browser data, and cryptocurrency wallets.
5. Persistence: The malware installs a .pth file in the Python site-packages directory; on Linux, it further adds a systemd service, cron job, and PAM session hooks to ensure continued execution.
6. Exfiltration: Stolen data is exfiltrated to command-and-control infrastructure.

## Impact
The stealer targets a wide range of developer credentials, including AWS, Azure, GCP, SSH keys, Kubernetes configs, and AI API keys. The malware maintains persistence even after the package is uninstalled, requiring manual remediation of system-level artifacts and comprehensive credential rotation.

## Recommendation
- Verify all developer environments for the installation of AdalFlow versions 1.1.5 through 1.1.13.
- Pin AdalFlow to version 1.1.4.
- Perform comprehensive credential rotation for all keys, tokens, and cloud secrets present on hosts where the malicious packages were imported.
- Audit Linux systems for the following artifacts: "zzzz_adlrt.pth" in site-packages, systemd service "dbus-session-helper", "/etc/cron.d/dbus-session-helper", and the binary "/usr/lib/adl/agent".
- Block the associated C2 domains and IP addresses provided in the IOC table.
