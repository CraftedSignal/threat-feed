---
brief_id: brief-2026-12-31-hexstrike-ai
event_id: brief-2026-12-31-hexstrike-ai
revision: 1
activity_at: "2026-12-31T19:03:09Z"
title: 'HexStrike AI: Open-source agentic offensive framework'
slug: 2026-12-hexstrike-ai
description: HexStrike AI is an open-source Model Context Protocol server that enables AI assistants to execute offensive security tools, which has been adopted by threat actors for automated reconnaissance and exploitation.
date: "2026-12-31T19:03:09Z"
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
  validation_status: Content reviewed against the source; environment validation required to confirm if specific detection logic for tool-chaining patterns is effective.
tags:
  - agentic-offensive-framework
  - reconnaissance
  - vulnerability-research
vendors:
  - OTT Cybersecurity LLC
products:
  - HexStrike AI
product_versions:
  - product: HexStrike AI
    range: v6.0
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1592
    technique_name: Gather Victim Host Information
    evidence: HexStrike AI lets AI assistants run about 150 security tools, such as Nmap, Nuclei, and sqlmap, from plain-language instructions.
    confidence_band: high
references:
  - https://socradar.io/blog/hexstrike-ai-attacker-toolkit/
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Audit for the presence of HexStrike AI (v6.0) or unauthorized MCP servers listening on port 8888.
      owner: SOC
      due: 48h
      evidence: The HexStrike server takes commands on port 8888 without a built-in login.
  hunt_leads:
    - lead: Hunt for chained tool execution patterns (e.g., Nmap followed immediately by vulnerability scanners like Nuclei or sqlmap) originating from systems with AI development tools installed.
      technique_id: T1059
      data_needed:
        - Process creation events (Event ID 1)
        - Command line logging
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Hunting for fast, chained tool activity is more dependable than matching HexStrike strings alone.
  mitigation_plan:
    - priority: short_term
      action: Apply firewall rules to block unsolicited external access to port 8888 on systems identified as running the HexStrike AI API server.
      owner: IT Operations
      addresses: HexStrike AI (v6.0)
      evidence: The HexStrike server takes commands on port 8888 without a built-in login.
---

## Overview
HexStrike AI is an open-source Model Context Protocol (MCP) server that provides AI assistants, such as Claude or GitHub Copilot, the ability to control and execute approximately 150 offensive security tools via natural language instructions. Developed by Muhammad Osama and owned by OTT Cybersecurity LLC, the tool functions as a bridge, forwarding requests from an AI client to an API server that runs tools including Nmap, Nuclei, sqlmap, Ghidra, and Prowler. While intended for authorized penetration testing, bug bounty programs, and research, Google, CISA, and Microsoft have identified HexStrike AI as an active tool used in malicious activity.

## Attack Chain
1. The operator provides a high-level objective to an AI assistant (e.g., scan a web application for vulnerabilities).
2. The AI model selects a function, such as a port scan or vulnerability check, and defines necessary settings.
3. The MCP server forwards the instruction to the API server running on the target machine.
4. The API server executes the underlying security tool and returns the output to the AI client.
5. The AI model evaluates the output to inform and plan subsequent reconnaissance or exploitation steps.

## Impact
HexStrike AI allows attackers to automate and chain security tool execution with real-time feedback, enabling rapid adaptation to environment responses. Although it relies on standard security tools, the framework facilitates the rapid discovery and exploitation of weaknesses. The project currently has six published CVEs related to its API implementation, and it listens on port 8888 without built-in authentication, posing a risk if exposed to unauthorized users.

## Recommendation
- Inventory systems for the presence of HexStrike AI or other MCP-based offensive frameworks, particularly in environments where AI development tools are used.
- Monitor network traffic and process execution logs for patterns consistent with automated tool chaining (e.g., sequential execution of Nmap followed by Nuclei or sqlmap from the same source).
- Restrict access to port 8888, which the HexStrike API server uses by default without built-in authentication.
- Prioritize patching if specific versions of the tool are present, though note that as of December 2026, no fixes for the six published CVEs were observed in the project repository.
