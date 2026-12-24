---
brief_id: brief-2026-12-23-openclaw-race-condition-ghsa-crg9-c62w-j2p5
event_id: brief-2026-12-23-openclaw-race-condition-ghsa-crg9-c62w-j2p5
revision: 1
activity_at: "2026-12-23T00:18:05Z"
title: OpenClaw OpenShell filesystem race condition (CVE-2026-100597)
slug: 2026-12-openclaw-race-condition-ghsa-crg9-c62w-j2p5
description: OpenClaw (npm package openclaw) is vulnerable to a Time-of-Check Time-of-Use (TOCTOU) race condition in OpenShell local mirror operations that allows for unauthorized filesystem modification outside the intended sandbox.
date: "2026-12-23T00:18:05Z"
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
  likelihood: roughly even chance
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:openclaw:openclaw:*:*:*:*:*:*:*:*
vendors:
  - OpenClaw
products:
  - OpenClaw
product_versions:
  - product: OpenClaw
    range: < 2026.7.1
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: An attacker able to win the race can cause a sandboxed operation to delete, create, or rename a host path outside the intended mirror root with the permissions of the OpenClaw process user.
    confidence_band: high
cves:
  - id: CVE-2026-100597
    cvss: 7.8
    epss: 0.00082
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-crg9-c62w-j2p5
  - https://cveawg.mitre.org/api/cve/CVE-2026-100597
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify filesystem mutation events (delete, mkdir, rename) originating from the OpenClaw process where the target path resolves to a location outside the expected mirror root directory.
      technique_id: T1068
      data_needed:
        - file_system_events
        - process_name
        - process_file_path
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An attacker able to win the race can cause a sandboxed operation to delete, create, or rename a host path outside the intended mirror root with the permissions of the OpenClaw process user.
  mitigation_plan:
    - priority: immediate
      action: Upgrade openclaw to 2026.7.1 or later
      addresses: CVE-2026-100597
      evidence: The issue is fixed in 2026.7.1.
  gaps:
    - Need specific telemetry for local mirror operations that could be used to baseline and alert on concurrent path changes in production environments.
---

## Overview
OpenClaw (npm package 'openclaw') versions before 2026.7.1 contain a Time-of-Check Time-of-Use (TOCTOU) race condition within the OpenShell component. The vulnerability affects filesystem mutation operations including `remove`, `mkdir`, and `rename`. Because the sandbox path-safety check occurs before the actual filesystem mutation, an attacker can modify the path concurrently to cause the operation to act on a target outside the intended mirror root. The operation is performed with the permissions of the user running the OpenClaw process.

## Impact
Successful exploitation allows an attacker to delete, create, or rename files and directories on the host filesystem outside of the intended sandbox. This occurs without requiring prior host filesystem access privileges.

## Recommendation
Upgrade `openclaw` to version 2026.7.1 or later. Prior to upgrading, restrict the use of OpenShell filesystem mutation operations for low-trust workloads and avoid concurrent modifications to mirror paths.
