---
brief_id: brief-2026-12-23-axios-prototype-pollution-ghsa-6746-99mh-37fc
event_id: brief-2026-12-23-axios-prototype-pollution-ghsa-6746-99mh-37fc
revision: 1
activity_at: "2026-12-23T00:18:52Z"
title: 'Axios: Prototype pollution gadget in fetch signal cleanup (CVE-2026-139876)'
slug: 2026-12-axios-prototype-pollution-ghsa-6746-99mh-37fc
description: Axios versions 1.7.6 through 1.20.0 contain an unsafe prototype-chain lookup in the fetch adapter's signal cleanup, which can lead to application process termination or arbitrary code execution in the presence of existing prototype pollution.
date: "2026-12-23T00:18:52Z"
type: advisory
types:
  - advisory
severities:
  - high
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
  - cpe:2.3:a:axios:axios:*:*:*:*:*:*:*:*
has_poc: true
vendors:
  - Axios
products:
  - axios
product_versions:
  - product: axios
    range: '>= 1.7.6, < 1.21.0'
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: An uncontrolled prototype-chain method probe (CWE-1321), used as a read-side gadget that upgrades a data-only prototype-pollution primitive into arbitrary in-process JavaScript execution.
cves:
  - id: CVE-2026-139876
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-6746-99mh-37fc
  - https://cveawg.mitre.org/api/cve/CVE-2026-139876
action_plan:
  priority: elevated
  immediate_actions:
    - action: Upgrade axios to 1.21.0 or later on all affected systems.
      due: Immediate
  hunt_leads:
    - lead: Identify Node.js applications using axios versions 1.7.6 through 1.20.0, specifically those utilizing the fetch adapter and AbortSignal configurations.
      data_needed:
        - Application package.json or dependency lock files
        - 'Codebase usage of axios.get or axios.post with {adapter: ''fetch'', signal: ...}'
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The defect is triggered specifically when the fetch adapter is used in conjunction with a user-supplied AbortSignal.
---

## Overview
Axios 1.7.6 through 1.20.0 contains a prototype pollution gadget within the fetch adapter's signal cleanup routine in lib/helpers/composeSignals.js. The library performs an unsafe lookup for an 'unsubscribe' property on an AbortSignal object, which can resolve to Object.prototype. If an attacker can pollute Object.prototype.unsubscribe, they can force the application to invoke arbitrary code or cause a process-terminating TypeError when the library attempts to clean up a request signal.

## Attack Chain
1. Attacker achieves prototype pollution to inject a truthy value into Object.prototype.unsubscribe.
2. Attacker induces the application to perform an HTTP request using the axios fetch adapter (either explicitly or via default selection).
3. Application provides a real AbortSignal (e.g., via config.signal) to the request.
4. Axios completes, aborts, or encounters an error during the request.
5. The library enters the fetch adapter's signal cleanup logic in composeSignals.js.
6. The library probes the AbortSignal for an 'unsubscribe' method; the lookup reaches the polluted Object.prototype.unsubscribe.
7. If the polluted value is a non-callable truthy value, a TypeError occurs and crashes the Node.js process. If the value is a function, it is executed within the application process.

## Impact
The primary security impact is a conditional denial of service (DoS) in Node.js environments due to an uncaught TypeError. If the polluted value is a callable function, it allows arbitrary in-process JavaScript execution, potentially enabling context exfiltration or unauthorized module state modification. This is contingent on a separate, successful prototype pollution primitive that can inject a function into the global prototype.

## Recommendation
- Upgrade axios to version 1.21.0 or later immediately.
- If patching is not immediately feasible, ensure that applications do not rely on the fetch adapter; prefer the default http or xhr adapters where possible.
- Audit application dependencies for existing prototype pollution vulnerabilities that could be leveraged as a prerequisite for this gadget.
- Avoid passing real AbortSignal instances (config.signal) in requests if cancellation is not strictly required until the library is patched.
