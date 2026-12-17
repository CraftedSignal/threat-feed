---
brief_id: brief-2026-12-17-oktos-framework
event_id: brief-2026-12-17-oktos-framework
revision: 1
activity_at: "2026-12-17T14:43:53Z"
title: 'Oktos: Agentic post-exploitation and C2 framework'
slug: 2026-12-oktos-framework
description: Oktos is a Chinese-developed post-exploitation and Command-and-Control (C2) framework that uses AI integration and a Model Context Protocol (MCP) server to automate post-compromise tasks.
date: "2026-12-17T14:43:53Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Content reviewed against SOCRadar source material.
has_poc: true
products:
  - Oktos
product_versions:
  - product: Oktos
    range: 0.3.0
affected_os:
  - Windows
  - Linux
  - macOS
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071
    technique_name: Application Layer Protocol
    evidence: It generates Windows and Linux executables, DLLs, webshells, and one-liners, with C2 channels over HTTP/S, WebSockets, RabbitMQ, and cloud object storage
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1106
    technique_name: Native API
    evidence: Oktos runs its capabilities as Beacon Object Files (BOFs) in memory for stealth
    confidence_band: high
references:
  - https://socradar.io/blog/oktos-agentic-c2-framework/
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Inventory network traffic for connections to Alibaba Cloud OSS, Tencent Cloud COS, Redis, or RabbitMQ that deviate from organizational baselines.
      owner: SOC
      due: 48h
      evidence: Oktos supports asynchronous C2 channels over Alibaba Cloud OSS, Tencent Cloud COS, Redis, and RabbitMQ.
  hunt_leads:
    - lead: Identify in-memory execution patterns and anomalous process loading of object files (BOFs).
      technique_id: T1106
      data_needed:
        - Sysmon Event ID 7 (Image load)
        - Memory scanning telemetry
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Oktos runs its capabilities as Beacon Object Files (BOFs) in memory for stealth.
---

## Overview

Oktos is a purpose-built, agentic post-exploitation Command-and-Control (C2) framework released in July 2026 as part of the XRED.TEAM suite. Developed in Go with a Vue.js frontend, the framework is designed for stealthy post-compromise operations, leveraging LLM integration and a built-in Model Context Protocol (MCP) server to automate tasks such as local host enumeration, Active Directory discovery, and lateral movement. It supports a variety of C2 transport protocols, including HTTP/S, WebSockets, Redis, RabbitMQ, and cloud object storage (Alibaba Cloud OSS, Tencent Cloud COS), facilitating traffic blending with legitimate enterprise services. Oktos utilizes in-memory execution via Beacon Object Files (BOFs) and generates standalone implants for Windows, Linux, and macOS environments.
