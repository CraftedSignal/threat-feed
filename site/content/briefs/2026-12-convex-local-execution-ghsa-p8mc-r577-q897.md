---
brief_id: brief-2026-12-12-convex-local-execution-ghsa-p8mc-r577-q897
event_id: brief-2026-12-12-convex-local-execution-ghsa-p8mc-r577-q897
revision: 1
activity_at: "2026-12-12T01:07:35Z"
title: 'Convex: Local code execution via cross-origin deployment key exposure'
slug: 2026-12-convex-local-execution-ghsa-p8mc-r577-q897
description: The Convex CLI version 1.22.0 through 1.40.0 in anonymous mode exposed admin keys via an overly permissive CORS configuration, allowing attackers to execute arbitrary Node.js code on the developer's machine.
date: "2026-12-12T01:07:35Z"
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
  validation_status: No atomic mapping needed; manual validation of patch versioning is sufficient.
has_poc: true
vendors:
  - Convex
products:
  - convex
product_versions:
  - product: convex
    range: '>= 1.22.0, < 1.41.0'
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: With an admin key, it can push functions to the anonymous deployment, including a Node.js action, and run them.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Any website visited while it ran could read the admin keys with a single fetch, deploy code to the local deployment, and run that code on the developer's computer.
    confidence_band: high
references:
  - https://github.com/advisories/GHSA-p8mc-r577-q897
  - https://github.com/convex/convex-backend/security/advisories/GHSA-qw8j-4xj7-6f28
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify child processes spawned by Node.js or the Convex CLI that execute arbitrary code, particularly unexpected Node.js actions triggered via the Convex development API.
      technique_id: T1059
      data_needed:
        - Process creation events
        - Process command-line arguments
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: With an admin key, it can push functions to the anonymous deployment, including a Node.js action, and run them. Node.js actions of local deployments run on the developer's machine as the user who runs the CLI.
    - lead: Monitor for unexpected inbound network connections to local ports 6790 and 6791 (or subsequent high ports if occupied) originating from web browser processes or initiated via cross-origin requests.
      technique_id: T1190
      data_needed:
        - Network connection logs
        - Process network socket binding events
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Any website visited while it ran could read the admin keys with a single fetch, deploy code to the local deployment, and run that code on the developer's computer. The CLI serves the dashboard on 127.0.0.1:6790, and a 'deployments API' on 127.0.0.1:6791.
  mitigation_plan:
    - priority: immediate
      action: Update to convex 1.48.0 or later
      evidence: The issue was fully resolved in version 1.48.0.
    - priority: immediate
      action: Transition local anonymous deployments to cloud deployments
      evidence: 'If you can’t update right away, don’t run the local deployment until you do: stop npx convex dev... and switch the project to a cloud dev deployment.'
  gaps:
    - No automated detection for local developer machine compromise via this vector exists.
---

## Overview

Versions of the Convex CLI from 1.22.0 to 1.40.0 incorrectly configured an internal HTTP server used in anonymous development mode. This server, typically listening on port 6791, returned sensitive deployment information, including admin keys, with headers permitting cross-origin access ('Access-Control-Allow-Origin: *'). An attacker able to lure a developer into visiting a malicious webpage could use standard web APIs to fetch these keys and subsequently deploy and execute arbitrary Node.js functions on the developer's local machine. While versions 1.41.0 to 1.47.0 partially addressed this by removing the API, they remained vulnerable to DNS rebinding attacks. The issue was fully resolved in version 1.48.0.

## Attack Chain

1. Developer initiates a local anonymous deployment using `npx convex dev`, which starts a local HTTP server with overly permissive CORS headers.
2. Attacker hosts a malicious webpage.
3. Victim (developer) visits the attacker's page while the local CLI is running.
4. Attacker's page executes a `fetch` request to the local deployment API (e.g., 127.0.0.1:6791).
5. Local server responds with the admin key of the anonymous deployment.
6. Attacker's page uses the stolen admin key to push malicious Node.js functions to the local deployment.
7. Malicious code executes on the developer's machine with the user's privileges.

## Impact

Successful exploitation results in arbitrary remote code execution on the developer's local machine. This vulnerability exclusively affects users operating in anonymous development mode or agent mode.

## Recommendation

1. Update the Convex CLI package to `1.48.0` or later immediately.
2. After updating, ensure all previous CLI processes are stopped and restarted.
3. If an immediate update is not possible, discontinue the use of anonymous local deployments and switch projects to use cloud-based development deployments via `npx convex deployment select dev`.
