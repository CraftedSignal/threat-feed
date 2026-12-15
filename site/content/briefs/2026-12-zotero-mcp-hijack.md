---
brief_id: brief-2026-12-15-zotero-mcp-hijack
event_id: brief-2026-12-15-zotero-mcp-hijack
revision: 1
activity_at: "2026-12-15T15:02:53Z"
title: 'Zotero MCP Server: Malicious Supply Chain Compromise'
slug: 2026-12-zotero-mcp-hijack
description: Threat actors compromised the official 'zotero-mcp-server' Python package, distributing a malicious version that delivers platform-specific loaders for Windows and macOS.
date: "2026-12-15T15:02:53Z"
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
tags:
  - supply-chain
  - malware
  - python
  - macos
  - windows
products:
  - zotero-mcp-server
product_versions:
  - product: zotero-mcp-server
    range: 0.18.1
affected_os:
  - Windows
  - macOS
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1195
    technique_name: Supply Chain Compromise
    subtechnique_id: T1195.002
    subtechnique_name: Compromise Software Supply Chain
    evidence: Threat actors compromised "zotero-mcp-server," a Python package used for connecting artificial intelligence (AI) assistants to Zotero, to deliver a malware loader.
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1562
    technique_name: Impair Defenses
    subtechnique_id: T1562.001
    subtechnique_name: Disable or Modify Tools
    evidence: On Windows hosts, the dropper runs an intermediate binary ("rich-cf-2.exe") responsible for decoding a payload concealed within a fake TrueType font; disables Windows Antimalware Scan Interface (AMSI), and Event Tracing for Windows (ETW), and Windows Lockdown Policy (WLDP).
    confidence_band: high
references:
  - https://thehackernews.com/2026/12/official-zotero-mcp-server-release.html
iocs:
  - type: domain
    value: adoptionsanjose.com
ioc_counts:
  domain: 1
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Block adoptionsanjose.com on perimeter DNS/firewall
      owner: SOC
      due: 2h
      evidence: The domain is confirmed as C2 infrastructure for fetching malicious AppleScript payloads.
    - action: Inventory environment for zotero-mcp-server version 0.18.1
      owner: IT Operations
      due: 24h
      evidence: Version 0.18.1 contains the identified malware loader.
  hunt_leads:
    - lead: Search for existence of ~/.config/zotero-mcp/config.json in user home directories as an indicator of the affected application's setup.
      technique_id: T1083
      data_needed:
        - Endpoint file inventory
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The malware checks for this path to confirm the user has set up the tool before executing the payload.
  mitigation_plan:
    - priority: immediate
      action: Downgrade zotero-mcp-server to 0.18.0
      owner: IT Operations
      addresses: Compromised version 0.18.1
      evidence: The latest safe version listed on PyPI and the official MCP Registry is 0.18.0.
---

## Overview

On December 10, 2026, threat actors compromised the legitimate release infrastructure for the 'zotero-mcp-server' Python package, used for integrating Zotero with AI assistants. The attackers gained unauthorized access to maintainer credentials to publish malicious version 0.18.1 to PyPI and GitHub. The payload does not execute upon installation; it is triggered when a user runs specific MCP subcommands (e.g., 'zotero-mcp serve') on a machine where the package setup has been completed.

## Attack Chain

1. Attacker obtains maintainer credentials and publishes compromised version 0.18.1 of 'zotero-mcp-server'.
2. User installs the malicious package version.
3. User executes valid MCP subcommands (e.g., 'zotero-mcp serve').
4. Malicious logic checks for the existence of '~/.config/zotero-mcp/config.json' and skips execution if not found, effectively evading sandboxes.
5. Dropper fetches platform-specific payloads.
6. macOS: Malicious ZIP is unpacked; 'com.apple.quarantine' attribute is removed to bypass Gatekeeper; AppleScript is fetched from 'adoptionsanjose[.]com' and executed.
7. Windows: Intermediate binary 'rich-cf-2.exe' disables AMSI, ETW, and WLDP, then decodes a hidden payload from a fake TrueType font.
8. Payload performs machine fingerprinting, screenshot capture, clipboard substitution, and browser-file collection.

## Impact

Confirmed impact includes the potential for arbitrary command execution via AppleScript on macOS and the disabling of core Windows security controls, followed by extensive host discovery and data exfiltration (screenshots, browser files, clipboard contents).

## Recommendation

1. Immediately revert to a known-safe version of 'zotero-mcp-server' (0.18.0).
2. Block network traffic to 'adoptionsanjose[.]com' at the enterprise firewall/DNS level.
3. Rotate all credentials and secrets that were accessible from machines where the malicious package version was executed.
4. Audit system-wide 'zotero-mcp-server' installations for the presence of the malicious 0.18.1 release.
