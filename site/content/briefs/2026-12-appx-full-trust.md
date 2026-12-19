---
brief_id: brief-2026-12-19-appx-full-trust
event_id: brief-2026-12-19-appx-full-trust
revision: 1
activity_at: "2026-12-19T12:15:51Z"
title: Windows AppX Deployment Full Trust Package Installation
slug: 2026-12-appx-full-trust
description: This detection monitors the installation of MSIX/AppX packages with full trust privileges, which execute with elevated privileges outside normal AppX container restrictions.
date: "2026-12-19T12:15:51Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: roughly even chance
tags:
  - attack.execution
  - attack.defense-impairment
vendors:
  - Microsoft
affected_os:
  - Windows
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/windows/builtin/appxdeployment_server/win_appxdeployment_server_full_trust_package_installation.yml
  - https://www.splunk.com/en_us/blog/security/msix-weaponization-threat-detection-splunk.html
rules:
  - title: Windows AppX Deployment Full Trust Package Installation
    description: Detects the installation of MSIX/AppX packages with full trust privileges which run with elevated privileges outside normal AppX container restrictions.
    platform: sigma
    severity: medium
    data_sources:
      - appxdeployment_server
      - windows
      - appxdeployment-server
rules_count: 1
---

## Overview
This detection identifies the installation of MSIX or AppX packages configured with full trust privileges. Packages with this configuration execute with elevated permissions, bypassing the typical sandboxing and security restrictions applied to standard AppX containers. This behavior is monitored via the Windows AppxDeployment-Server service.

## Attack Chain
- Execution: The installation of full-trust packages allows for execution outside normal container restrictions.
- Defense Evasion: Utilization of full-trust packages may be used to bypass trust controls.

## Impact
Full trust packages operate with elevated privileges, potentially circumventing established application container protections.

## Recommendation
Deploy the provided Sigma rule to monitor Event ID 400 within the AppxDeployment-Server log channel. Because this rule filters for known legitimate installation paths and processes, it is recommended to baseline your environment for local application deployment patterns before moving the rule to an active alerting state.
