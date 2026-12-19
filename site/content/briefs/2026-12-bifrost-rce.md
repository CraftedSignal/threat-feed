---
brief_id: brief-2026-12-16-bifrost-rce
event_id: brief-2026-12-16-bifrost-rce
revision: 1
activity_at: "2026-12-16T12:53:49Z"
title: 'Bifrost: Unauthenticated Remote Code Execution (CVE-2026-90898)'
slug: 2026-12-bifrost-rce
description: An unauthenticated remote code execution vulnerability in Bifrost transports allows arbitrary command execution via the management API when authentication is disabled.
date: "2026-12-16T12:53:49Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  likelihood: likely
cpes:
  - cpe:2.3:a:maximhq:bifrost:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=13D85880-E1CF-5055-B951-1E300B5237B9&utm_source=rss&utm_medium=rss
tags:
  - rce
  - ai-gateway
  - credential-theft
vendors:
  - maximhq
products:
  - github.com/maximhq/bifrost/transports
affected_os:
  - Linux
  - macOS
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An unauthenticated POST to /api/mcp/client allows registration of an MCP stdio client with an arbitrary command and arguments.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Bifrost starts that program in the gateway the moment the client is added.
cves:
  - id: CVE-2026-90898
    cvss: 9.8
    epss: 0.02587
    kev_status: "false"
references:
  - https://cveawg.mitre.org/api/cve/CVE-2026-90898
  - https://sploitus.com/exploit?id=13D85880-E1CF-5055-B951-1E300B5237B9&utm_source=rss&utm_medium=rss
action_plan:
  hunt_leads:
    - lead: Search web server access logs for POST requests directed at '/api/mcp/client' originating from external or unauthorized network segments, specifically looking for attempts that precede command execution patterns.
      technique_id: T1190
      data_needed:
        - web_server_access_logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An unauthenticated POST to /api/mcp/client allows registration of an MCP stdio client with an arbitrary command and arguments.
    - lead: Identify child processes spawned by the Bifrost gateway process (or the associated web server service account). Monitor for execution of shell commands or unexpected binaries triggered shortly after a network connection to the gateway management API.
      technique_id: T1059
      data_needed:
        - process_creation_logs
        - parent_process_guid
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Bifrost starts that program in the gateway the moment the client is added, executing as the Bifrost process user.
---

## Overview
Bifrost is an open-source AI gateway that routes requests to LLM providers and stores configuration, including provider keys and cloud credentials. CVE-2026-90898 exists in the management API of the Bifrost transport layer. By default, management authentication is disabled (governance.auth_config.is_enabled set to false), allowing unauthenticated callers to register an MCP (Model Context Protocol) stdio client via a POST request to /api/mcp/client. 

## Attack Chain
An attacker can send an unauthenticated POST request to /api/mcp/client containing a command and arguments. The Bifrost gateway executes this program as the Bifrost process user (e.g., appuser on the official image) immediately upon registration, without requiring an MCP handshake.

## Impact
Successful exploitation allows unauthenticated remote code execution with the privileges of the Bifrost process user. This can lead to the exfiltration of the configuration database, which may contain sensitive LLM provider keys and cloud credentials.

## Recommendation
- Upgrade to Bifrost transports version 2.1.0 or later, which rejects unauthenticated stdio MCP client registration with a 403 error.
- Enable management authentication by setting governance.auth_config.is_enabled to true, use strong administrator credentials, and ensure the management listener is firewalled from untrusted networks.
- If the gateway was previously exposed with authentication disabled, rotate all secrets and credentials previously accessible to the Bifrost process.
