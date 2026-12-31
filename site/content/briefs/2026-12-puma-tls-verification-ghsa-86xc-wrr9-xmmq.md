---
brief_id: brief-2026-12-31-puma-tls-verification-ghsa-86xc-wrr9-xmmq
event_id: brief-2026-12-31-puma-tls-verification-ghsa-86xc-wrr9-xmmq
revision: 1
activity_at: "2026-12-31T18:37:55Z"
title: 'Puma: pumactl TLS identity verification failure (CVE-2026-162796)'
slug: 2026-12-puma-tls-verification-ghsa-86xc-wrr9-xmmq
description: Puma's control CLI, pumactl, fails to verify TLS server identities when connecting to an ssl:// control URL, allowing man-in-the-middle attackers to intercept control tokens.
date: "2026-12-31T18:37:55Z"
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
  likelihood: roughly even chance
vendors:
  - Puma
products:
  - puma
product_versions:
  - product: puma
    range: '>= 4.3.0, < 7.2.2'
  - product: puma
    range: '>= 8.0.0, < 8.0.3'
cves:
  - id: CVE-2026-162796
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-86xc-wrr9-xmmq
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify instances of pumactl being invoked with 'ssl://' control URLs in process execution logs.
      technique_id: T1552.001
      data_needed:
        - process_creation
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Only deployments that run pumactl against an ssl:// control URL are affected.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to Puma 7.2.2 or 8.0.3
      evidence: Users should upgrade to versions 7.2.2 or 8.0.3.
    - priority: short_term
      action: Migrate to Unix control sockets
      evidence: Use a local Unix control socket instead of an ssl:// control URL.
---

## Overview
Puma versions 4.3.0 through 7.2.1 and 8.0.0 through 8.0.2 contain a vulnerability where the `pumactl` tool does not verify the TLS identity of SSL control servers. When connecting to an `ssl://` control URL, the client accepts any certificate provided by the server, enabling an attacker positioned on the network path to perform a man-in-the-middle (MITM) attack. By presenting a fraudulent certificate, the attacker can intercept the authentication token and subsequently issue unauthorized administrative commands, such as stop, restart, or stats, to the actual Puma control server.

## Impact
Successful exploitation allows an attacker to gain unauthorized control over the Puma server, potentially leading to service interruption or sensitive information disclosure via the status API. Only deployments specifically configured to use `ssl://` control URLs are affected; default configurations and those using `unix://` control sockets remain unaffected.

## Recommendation
- Upgrade `puma` to version 7.2.2 or 8.0.3 to resolve the vulnerability.
- If an upgrade is not immediately feasible, switch to local `unix://` control sockets.
- If `ssl://` control URLs must remain in use, ensure that proper certificate validation is performed, using the `--control-ca-file` flag when connecting to environments utilizing private or self-signed certificates.
