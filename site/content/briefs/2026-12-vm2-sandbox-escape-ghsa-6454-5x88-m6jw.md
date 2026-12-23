---
brief_id: brief-2026-12-23-vm2-sandbox-escape-ghsa-6454-5x88-m6jw
event_id: brief-2026-12-23-vm2-sandbox-escape-ghsa-6454-5x88-m6jw
revision: 1
activity_at: "2026-12-23T00:17:57Z"
title: vm2 Host Promise Species Handling Sandbox Escape (CVE-2026-93606)
slug: 2026-12-vm2-sandbox-escape-ghsa-6454-5x88-m6jw
description: vm2 versions 3.12.0 and earlier contain a sandbox escape vulnerability where improper handling of host-realm Promise objects allows bypassing the bridge's rejection sanitizer, leading to arbitrary code execution on the host.
date: "2026-12-23T00:17:57Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:patriksimek:vm2:*:*:*:*:*:node.js:*:*
vendors:
  - patriksimek
products:
  - vm2
product_versions:
  - product: vm2
    range: < 3.12.1
cves:
  - id: CVE-2026-93606
    cvss: 10
    epss: 0.00518
    kev_status: "false"
references:
  - https://cveawg.mitre.org/api/cve/CVE-2026-93606
  - https://github.com/advisories/GHSA-6454-5x88-m6jw
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Upgrade vm2 to 3.12.1 or later
      addresses: CVE-2026-93606
      evidence: Fixed in 3.12.1.
---

## Overview
vm2 (npm) versions 3.12.0 and earlier contain a sandbox escape in `VM` and `NodeVM`. When an embedder exposes a host API that returns a host-realm Promise, the bridge's rejection sanitizer only wraps `then`/`catch` rejection slots that hold a function. The sandbox-side `Symbol.species`/`.then` neutralization is installed only on the sandbox intrinsic `Promise.prototype`, so it never applies to a host Promise. Code running inside the sandbox can overwrite `p.constructor[Symbol.species]` on the host Promise and then call `p.then()` with no `onRejected` handler; V8 substitutes its internal `Thrower`, which re-throws the raw host rejection value into a resolve/reject closure captured by the attacker. This delivers an unsanitized, fully functional bridge proxy of the host object to sandboxed code, bypassing `handleException` and `hostPromiseSanitizeReject`.

## Attack Chain
1. Embedder exposes a host-realm Promise to the sandbox.
2. Attacker overwrites `p.constructor[Symbol.species]` on the host Promise.
3. Attacker calls `p.then()` with no `onRejected` handler, forcing V8 to use an internal `Thrower` that bypasses the bridge's callback-wrapping logic.
4. The raw host rejection value (a bridge proxy) is captured in a sandbox-side closure.
5. The attacker uses the proxy to interact with host objects, leading to host-side operations.

## Impact
If the rejection value is host-pivotable (e.g., a host `process` object), this results in arbitrary code execution on the host.

## Recommendation
Upgrade `vm2` to version 3.12.1 or later.
