---
brief_id: brief-2026-12-16-python-start-files
event_id: brief-2026-12-16-python-start-files
revision: 1
activity_at: "2026-12-16T18:22:42Z"
title: 'Python: Persistence via startup entry point files'
slug: 2026-12-python-start-files
description: Adversaries can achieve persistence or privilege escalation by creating or modifying .start files within Python 3.15 site-packages directories.
date: "2026-12-16T18:22:42Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Detection logic defined based on provided EQL source query.
tags:
  - persistence
  - linux
  - threat-detection
vendors:
  - Python Software Foundation
products:
  - Python
product_versions:
  - product: Python
    range: '>= 3.15'
affected_os:
  - Linux
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_python_start_file_creation.toml
  - https://dfir.ch/posts/today_i_learned_python_start_files/
  - https://peps.python.org/pep-0829/
rules:
  - title: Detect Python .start file creation or modification
    description: Detects the creation or modification of Python .start files within typical site-packages or dist-packages directories, which can be used for persistence.
    platform: sigma
    severity: low
    tactics:
      - persistence
    data_sources:
      - file_event
      - linux
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy Sigma detection rule to monitor .start file creation.
      owner: Detection Engineering
      due: 48h
      evidence: Rule provided in threat source.
  hunt_leads:
    - lead: Identify existing .start files in critical Python environments and audit content.
      technique_id: T1546.018
      data_needed:
        - File system listing of site-packages directories
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: Files in these locations execute automatically on Python 3.15 interpreter startup.
---

## Overview
Python 3.15 introduced .start files as structured startup entry points. During interpreter initialization, the Python interpreter processes these files located in site-packages or dist-packages directories and invokes referenced callables before user-supplied code runs. Adversaries can abuse this mechanism to establish persistence or execute code with the privileges of any Python process that loads the affected interpreter. 

## Impact
If an adversary successfully writes a malicious .start file into a system-wide or user-specific site-packages directory, the code will execute automatically every time the associated Python interpreter is invoked. This can lead to persistent backdoor access or privilege escalation if the affected Python process runs with elevated permissions.

## Recommendation
- Deploy the provided detection logic to monitor for the creation or modification of files with a .start extension within Python package directories.
- During incident response, avoid starting the affected interpreter normally; inspect files externally or use the Python -S flag to prevent automatic execution of startup hooks.
- Review all .start files in critical environments to ensure they originate from verified, approved package installation workflows.
- Isolate hosts where unauthorized .start files are identified and audit the associated module code for malicious activity.
