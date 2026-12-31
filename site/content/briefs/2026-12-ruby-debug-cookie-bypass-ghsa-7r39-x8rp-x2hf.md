---
brief_id: brief-2026-12-31-ruby-debug-cookie-bypass-ghsa-7r39-x8rp-x2hf
event_id: brief-2026-12-31-ruby-debug-cookie-bypass-ghsa-7r39-x8rp-x2hf
revision: 1
activity_at: "2026-12-31T18:37:38Z"
title: 'Ruby debug: Remote debugger cookie authentication bypass (CVE-2026-162279)'
slug: 2026-12-ruby-debug-cookie-bypass-ghsa-7r39-x8rp-x2hf
description: The Ruby 'debug' gem fails to validate authentication cookies for DAP and CDP client protocols, allowing unauthorized remote execution of arbitrary Ruby code.
date: "2026-12-31T18:37:38Z"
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
  - cpe:2.3:a:ruby:debug:*:*:*:*:*:*:*:*
vendors:
  - Ruby
products:
  - debug
product_versions:
  - product: debug
    range: < 1.11.2
cves:
  - id: CVE-2026-162279
    cvss: 9.2
    epss: 0.00516
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-7r39-x8rp-x2hf
  - https://cveawg.mitre.org/api/cve/CVE-2026-162279
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Upgrade the 'debug' gem to version 1.11.2 or later
      evidence: Fixed in debug 1.11.2.
    - priority: short_term
      action: Restrict debugger access to 127.0.0.1 or use UNIX domain sockets if cookies are not viable
      evidence: Keep the debugger on the default UNIX domain socket, or bind TCP to 127.0.0.1 and restrict who can reach it.
---

## Overview

The 'debug' gem for Ruby fails to enforce configured connection cookies for Debug Adapter Protocol (DAP) and Chrome DevTools Protocol (CDP) clients because these protocols do not support transmitting the authentication cookie. When a remote debugger is explicitly configured to listen on a TCP/IP interface reachable by unauthorized users, an attacker can connect without the cookie, establish a full debugger session, and execute arbitrary Ruby code within the debuggee process.

This issue is only present when the debugger is configured with a cookie (--cookie, RUBY_DEBUG_COOKIE, or the cookie: option) and is exposed on a reachable network interface.

## Impact

Successful exploitation allows an unauthenticated attacker with network access to the debugger port to achieve arbitrary code execution in the context of the running Ruby process.

## Recommendation

- Update the 'debug' gem to version 1.11.2 or later.
- If a cookie cannot be used, do not rely on it for access control. Keep the debugger on the default UNIX domain socket or bind the TCP listener to 127.0.0.1 to restrict access to local processes only.
- Ensure developers connecting via VS Code or Chrome DevTools do not configure a cookie, as these protocols cannot support them.
