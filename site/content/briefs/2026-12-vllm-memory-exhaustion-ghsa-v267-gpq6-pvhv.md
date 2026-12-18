---
brief_id: brief-2026-12-17-vllm-memory-exhaustion-ghsa-v267-gpq6-pvhv
event_id: brief-2026-12-17-vllm-memory-exhaustion-ghsa-v267-gpq6-pvhv
revision: 1
activity_at: "2026-12-17T01:48:30Z"
title: 'vLLM: Denial of service via oversized image processing (CVE-2026-59719)'
slug: 2026-12-vllm-memory-exhaustion-ghsa-v267-gpq6-pvhv
description: The vLLM multimodal image loader can exhaust server memory and disrupt service when decoding images with excessive dimensions.
date: "2026-12-17T01:48:30Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:vllm:vllm:*:*:*:*:*:*:*:*
tags:
  - denial-of-service
vendors:
  - vLLM
products:
  - vllm
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Exhausting host memory can terminate the API worker and interrupt service for other requests.
cves:
  - id: CVE-2026-59719
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-v267-gpq6-pvhv
action_plan:
  hunt_leads:
    - lead: Identify API worker crashes or sudden termination events occurring immediately following the processing of user-submitted image requests, specifically looking for process exit codes associated with out-of-memory errors.
      technique_id: T1499
      data_needed:
        - vllm_api_logs
        - system_resource_telemetry
        - container_orchestration_event_logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Exhausting host memory can terminate the API worker and interrupt service for other requests.
---

## Overview

The vLLM multimodal image loader is vulnerable to memory exhaustion when decoding images with excessive dimensions, as it fails to enforce pixel limits prior to normalization and pixel decoding. This issue is tracked as CVE-2026-59719.

## Attack Chain

Deployments that accept user-supplied images are vulnerable to this issue. An attacker can provide an oversized image that forces the server to allocate substantially more memory than the encoded file occupies during the decoding process.

## Impact

Exhausting host memory can terminate the API worker and interrupt service for other requests.

## Recommendation

- Upgrade `vllm` to version 0.25.0 or later.
- Maintain a finite pixel limit enabled on deployments that accept untrusted images by configuring the `VLLM_MAX_IMAGE_PIXELS` environment variable.
