---
brief_id: brief-2026-12-15-mint-memory-dos-ghsa-c59h-fq4p-r36r
event_id: brief-2026-12-15-mint-memory-dos-ghsa-c59h-fq4p-r36r
revision: 1
activity_at: "2026-12-15T22:13:10Z"
title: Mint HTTP/1 chunked response decoder memory exhaustion (CVE-2026-56810)
slug: 2026-12-mint-memory-dos-ghsa-c59h-fq4p-r36r
description: Mint (Elixir HTTP client) is vulnerable to a denial-of-service attack due to unbounded memory consumption when processing chunked transfer-encoded responses.
date: "2026-12-15T22:13:10Z"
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
  validation_status: All technical facts confirmed against CVE-2026-56810 documentation.
cpes:
  - cpe:2.3:a:elixir_mint:mint:*:*:*:*:*:*:*:*
tags:
  - attack.impact
vendors:
  - elixir-mint
products:
  - Mint
product_versions:
  - product: Mint
    range: < 1.9.1
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Allocation of Resources Without Limits or Throttling vulnerability in elixir-mint mint (Mint.HTTP1 module) allows a denial of service via an oversized chunked transfer-encoded response.
    confidence_band: high
cves:
  - id: CVE-2026-56810
    epss: 0.00429
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-c59h-fq4p-r36r
  - https://cveawg.mitre.org/api/cve/CVE-2026-56810
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify Erlang/Elixir process memory spikes correlated with outbound HTTP connections to external, non-reputable, or dynamically generated URLs. Look for long-lived socket connections that persist without emitting downstream :data messages to the application, indicating the Mint.HTTP1 decoder is buffering unclosed chunks.
      technique_id: T1499
      data_needed:
        - BEAM VM process memory statistics
        - Erlang/Elixir application logs (Mint request tracking)
        - Outbound network flow logs (destination IP/domain)
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The Mint.HTTP1 decoder does not release partial chunks to the caller until the full declared chunk length is received; a malicious server can announce an enormous chunk size and dribble bytes, forcing the client to accumulate the whole buffer in memory.
  mitigation_plan:
    - priority: immediate
      action: Upgrade Mint to version 1.9.1 or later
      evidence: 'CVE-2026-56810 / mint: fixed release 1.9.1 (affected >= 0.5.0, < 1.9.1)'
  gaps:
    - No network-based detection signatures available; memory usage monitoring is the primary indicator of exploitation.
---

## Overview
Mint's `Mint.HTTP1` module is susceptible to a denial-of-service (DoS) vulnerability caused by unbounded memory allocation during the processing of HTTP/1 chunked responses. The decoder fails to validate the declared chunk size and buffers incoming fragments until the full declared length is received. An attacker-controlled server can announce a massive chunk size (e.g., 2 GiB) and slowly stream data without completing the chunk, forcing the Mint client to exhaust system memory and crash.

## Attack Chain
1. A client connects to an attacker-controlled or compromised HTTP server (e.g., via SSRF, webhooks, or following redirects).
2. The attacker server replies with an `HTTP/1.1 200 OK` header containing `Transfer-Encoding: chunked`.
3. The attacker server sends a large chunk size declaration (e.g., 7FFFFFFF).
4. The attacker server begins dribbling fragments of the chunked body at a slow rate.
5. The Mint `add_body_to_buffer/2` function receives these fragments and appends them to an unbounded iolist.
6. The client process memory usage grows proportionally with the dribbled data as it waits for the chunk to complete.
7. When the memory reaches the system limit, the application crashes, resulting in a denial-of-service.

## Impact
Remote, unauthenticated attackers can cause application crashes and potential service disruption. This vulnerability significantly impacts applications that rely on Mint to fetch untrusted content, such as web scrapers, proxy services, or systems that process user-supplied URLs.

## Recommendation
Upgrade the `mint` package to version 1.9.1 or later to implement proper bounds checking for chunked transfer-encoding.
