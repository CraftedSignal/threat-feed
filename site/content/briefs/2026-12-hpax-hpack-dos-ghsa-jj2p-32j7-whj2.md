---
brief_id: brief-2026-12-15-hpax-hpack-dos-ghsa-jj2p-32j7-whj2
event_id: brief-2026-12-15-hpax-hpack-dos-ghsa-jj2p-32j7-whj2
revision: 1
activity_at: "2026-12-15T22:13:20Z"
title: 'hpax: Unbounded HPACK integer decoding denial of service (CVE-2026-58226)'
slug: 2026-12-hpax-hpack-dos-ghsa-jj2p-32j7-whj2
description: The hpax library for Elixir is vulnerable to an algorithmic complexity denial of service due to an lack of bounds checking when decoding HPACK variable-length integers, allowing unauthenticated attackers to exhaust CPU resources.
date: "2026-12-15T22:13:20Z"
type: advisory
types:
  - advisory
severities:
  - medium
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
  - cpe:2.3:a:elixir_mint:hpax:*:*:*:*:*:*:*:*
tags:
  - attack.impact
  - CVE-2026-58226
vendors:
  - elixir-mint
products:
  - hpax
product_versions:
  - product: hpax
    range: < 1.0.4
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    subtechnique_id: T1499.001
    subtechnique_name: OS Exhaustion Flood
    evidence: Inefficient Algorithmic Complexity vulnerability in elixir-mint hpax allows unauthenticated denial-of-service via unbounded HPACK integer decoding.
    confidence_band: high
cves:
  - id: CVE-2026-58226
    epss: 0.00574
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-jj2p-32j7-whj2
  - https://cveawg.mitre.org/api/cve/CVE-2026-58226
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify HTTP/2 requests with unusually large header blocks or repeated sequences of 0xFF octets, which indicate exploitation of unbounded HPACK integer decoding. Monitor for spikes in CPU utilization on nodes running services that utilize the 'hpax' library to process incoming HTTP/2 headers.
      technique_id: T1499
      data_needed:
        - HTTP server access logs
        - Process CPU usage metrics
        - Network packet captures
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An unauthenticated remote attacker can send small, cheaply-generated header blocks that each consume a large, superlinear amount of server CPU by exploiting the lack of a cap on the decoded HPACK integer value or continuation octets.
  mitigation_plan:
    - priority: immediate
      action: Upgrade elixir-mint/hpax to version 1.0.4 or later.
      evidence: The vulnerability is fixed in version 1.0.4.
  gaps:
    - No specific Sigma detection rules were identified for this vulnerability due to the protocol-level nature of the attack.
---

## Overview

The hpax library, used for decoding HPACK (HTTP/2 header compression) in the Elixir Mint/Bandit ecosystem, fails to impose limits on the length or value of decoded variable-length integers. The vulnerability exists within the `decode_remaining_integer/3` function, which continues to accumulate values based on continuation octets without a maximum value cap or a limit on the number of octets processed. Because the BEAM runtime uses arbitrary-precision integers, the process performs superlinear (O(N^2)) bignum arithmetic, allowing an attacker to craft a small HTTP/2 header block that forces excessive CPU and memory consumption.

## Impact

An unauthenticated remote attacker can trigger a denial-of-service condition on any server or application utilizing the hpax library. By sending a specially crafted HPACK header fragment with a large number of continuation octets, an attacker can exhaust server CPU resources and potentially transient memory, leading to service degradation or unavailability for legitimate users.

## Recommendation

Upgrade the hpax package to version 1.0.4 or later. For environments using older versions, ensure that HTTP/2 header block inputs are validated or restricted before being passed to the library, although upgrading is the only confirmed remediation.
