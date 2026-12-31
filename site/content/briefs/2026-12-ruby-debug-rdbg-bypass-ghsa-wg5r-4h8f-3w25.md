---
brief_id: brief-2026-12-31-ruby-debug-rdbg-bypass-ghsa-wg5r-4h8f-3w25
event_id: brief-2026-12-31-ruby-debug-rdbg-bypass-ghsa-wg5r-4h8f-3w25
revision: 1
activity_at: "2026-12-31T18:37:42Z"
title: 'Ruby debug: Remote rdbg cookie bypass (CVE-2026-162280)'
slug: 2026-12-ruby-debug-rdbg-bypass-ghsa-wg5r-4h8f-3w25
description: A vulnerability in the Ruby 'debug' gem allows unauthenticated attackers to bypass cookie authentication and execute arbitrary code by sending a sentinel value during the debugger greeting.
date: "2026-12-31T18:37:42Z"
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
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:rubygems:debug:*:*:*:*:*:*:*:*
tags:
  - cve-2026-162280
vendors:
  - RubyGems
products:
  - debug
product_versions:
  - product: debug
    range: '>= 1.6.0, < 1.11.2'
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: The connected client gets a full debugger session and can execute arbitrary Ruby code in the debuggee process.
    confidence_band: high
cves:
  - id: CVE-2026-162280
    cvss: 9.2
    epss: 0.00516
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-wg5r-4h8f-3w25
  - https://cveawg.mitre.org/api/cve/CVE-2026-162280
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify inbound network connections to debugger ports (defaulting to TCP) where the initial greeting sequence includes the '-' sentinel value or lacks the expected authentication cookie, indicating an attempt to gain unauthorized access to the Ruby debug session.
      technique_id: T1059
      data_needed:
        - Network connection logs
        - Process command-line arguments
        - Application-layer traffic logs for Ruby debug sessions
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The connected client gets a full debugger session and can execute arbitrary Ruby code in the debuggee process, achieved by sending a '-' sentinel or omitting the cookie option during the debugger greeting.
  mitigation_plan:
    - priority: immediate
      action: Upgrade Ruby debug gem to version 1.11.2 or later.
      evidence: Fixed in debug 1.11.2.
    - priority: short_term
      action: Restrict debugger interface binding to 127.0.0.1 or utilize local-only UNIX domain sockets.
      evidence: Keep the debugger on the default UNIX domain socket, or bind TCP to 127.0.0.1 and restrict who can reach it.
---

## Overview

The Ruby 'debug' gem, which provides remote debugging functionality, contains a flaw where the connection cookie mechanism can be bypassed. From version 1.6.0 until 1.11.2, the debugger improperly validates the greeting message from a client. An attacker who sends a '-' sentinel or omits the cookie option can gain access to a full debugger session if the debugger is configured with a connection cookie.

## Impact

When successfully exploited, an unauthenticated attacker can execute arbitrary Ruby code within the debuggee process. This vulnerability only affects deployments where the debugger is explicitly opened over a reachable TCP interface and relies on a connection cookie (--cookie, RUBY_DEBUG_COOKIE, or the cookie: option) for access control. Default deployments using UNIX domain sockets or localhost-only TCP bindings are not affected.

## Recommendation

- Update the 'debug' gem to version 1.11.2 or later.
- If patching is not immediately possible, disable reliance on the connection cookie for remote access control. Configure the debugger to listen only on local UNIX domain sockets or bind TCP listeners exclusively to 127.0.0.1.
