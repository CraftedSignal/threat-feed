---
brief_id: brief-2026-12-10-enclave-sandbox-escape-ghsa-7h2h-f5h3-mjg5
event_id: brief-2026-12-10-enclave-sandbox-escape-ghsa-7h2h-f5h3-mjg5
revision: 1
activity_at: "2026-12-10T00:38:29Z"
title: 'Enclave: Sandbox escape in @enclave-vm/core'
slug: 2026-12-enclave-sandbox-escape-ghsa-7h2h-f5h3-mjg5
description: A vulnerability in @enclave-vm/core allows sandboxed scripts to obtain host-realm function objects, leading to potential arbitrary code execution in the host process.
date: "2026-12-10T00:38:29Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:agentfront:enclave:*:*:*:*:*:node.js:*:*
has_poc: true
vendors:
  - agentfront
products:
  - '@enclave-vm/core'
cves:
  - id: CVE-2026-129311
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-7h2h-f5h3-mjg5
  - https://cveawg.mitre.org/api/cve/CVE-2026-129311
---

## Overview
@enclave-vm/core versions up to and including 2.18.0 are vulnerable to a sandbox escape that allows script execution in the host realm. The issue stems from the membrane implementation, which improperly proxies host functions, and defects in the sandbox configuration that fail to effectively remove sensitive global objects or enforce strict mode.

## Attack Chain
The vulnerability allows a script to obtain a function object of the host realm. Because the engine attributes callables to the realm of their innermost target, host functions proxied by the membrane are treated as host objects, bypassing intended sandbox restrictions. Furthermore, globals such as Function, eval, globalThis, Proxy, and Reflect remain accessible, and the environment defaults to sloppy mode, facilitating the transition from the sandbox to the host process.

## Impact
Any script executed by the enclave may perform arbitrary code execution within the host process, utilizing the privileges of that process.

## Recommendation
- Upgrade @enclave-vm/core to version 2.19.0 or later to apply the necessary fixes to the membrane, global scope management, and script execution mode.
- Until upgrading, run the enclave in a separate process that has no credentials and no network access a script should not have.
