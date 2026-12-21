---
brief_id: brief-2026-08-puwell-auth-bypass
event_id: brief-2026-08-puwell-auth-bypass
revision: 3
activity_at: "2026-12-21T19:36:30Z"
revision_history:
  - revision: 2
    at: "2026-12-21T19:36:30Z"
    checksum: sha256:8d6f6e5002999a772a029156f02cc207d69ca500511433c3e8ce84711a076a1e
    summary: added CVE-2026-61515; ip camera version firmware 2.x - 4.x
    changed_fields:
      - action_plan
      - content
      - iocs
      - lastmod
      - priority_score
      - priority_signals
      - references
      - ttps
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-61515
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:47c32a2e17eae0fe3dee78295d61d631b281d742a6f4614a5cfc04e037062c14
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Authentication Bypass in Puwell IP Camera Firmware
slug: 2026-08-puwell-auth-bypass
description: Puwell IP Camera firmware versions 2.x through 4.x contain an authentication bypass vulnerability (CVE-2026-61514) allowing unauthenticated attackers to control device functions via TCP port 23456.
date: "2026-08-04T15:43:50Z"
lastmod: "2026-12-21T19:36:01Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Source documentation verified
vendors:
  - Puwell
  - Puwell Technology Inc.
products:
  - IP Camera
  - IP Camera (firmware 2.x - 4.x)
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Puwell IP Camera firmware versions 2.x through 4.x contains an authentication bypass vulnerability that allows unauthenticated attackers to access device functions by sending protocol-conforming packets over TCP port 23456 without credentials.
    confidence_band: high
cves:
  - id: CVE-2026-61514
    cvss: 9.8
    kev_status: unknown
  - id: CVE-2026-61515
    cvss: 9.8
    epss: 0.01617
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-61514
  - https://www.vulncheck.com/advisories/puwell-ip-camera-2-x-4-x-unauthenticated-access-via-tcp-port-23456
  - https://damiri.fr/fr/cve/CVE-2026-61514
  - https://nvd.nist.gov/vuln/detail/CVE-2026-61515
  - https://www.cve.org/CVERecord?id=CVE-2026-61514
  - https://www.cve.org/CVERecord?id=CVE-2026-61515
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Block ingress traffic to TCP port 23456 on perimeter firewalls for internal IP camera assets
      owner: IT Operations
      due: 24h
      evidence: Vulnerability allows unauthenticated access via TCP port 23456
  hunt_leads:
    - lead: Review available firewall or network-flow records for access to the affected camera control services from sources outside the approved management inventory. Investigate unexpected management access with the device owner; a connection or service port alone is not proof of exploitation.
      technique_id: T1190
      data_needed:
        - Camera-destination firewall or network-flow records, if collected
        - Approved camera and management-source inventory
      disposition: close_gap_first
      evidence: The CNA records identify unauthenticated access on TCP 23456 and a separate DebugShell service on TCP 34567.
  mitigation_plan:
    - priority: immediate
      action: Isolate IP cameras into a dedicated, non-routable management network
      owner: IT Operations
      addresses: CVE-2026-61514
      evidence: Unauthenticated access vulnerability
updates:
  - at: "2026-08-04T15:43:54Z"
    level: L2
    summary: added CVE-2026-61515; ip camera version firmware 2.x - 4.x
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-61515
---

## Overview

Puwell IP Camera firmware versions 2.x through 4.x are affected by an authentication bypass vulnerability, identified as CVE-2026-61514. The flaw resides in the proprietary control protocol used by the devices, specifically in how they handle the Session field within the protocol header. An unauthenticated attacker can send crafted, protocol-conforming packets to TCP port 23456 to bypass security checks. Successful exploitation grants an attacker full control over the device, including the ability to view live video streams, manipulate pan and tilt motor functions, toggle audio recording, or force a remote device restart. This vulnerability poses a significant risk to the integrity and privacy of environments deploying these cameras, as it requires no credentials to execute.

## Attack Chain

1. Attacker performs network reconnaissance to identify reachable Puwell IP Cameras listening on TCP port 23456.
2. Attacker initiates a connection to the target device on TCP port 23456.
3. Attacker crafts a protocol-conforming packet for the proprietary control interface.
4. Attacker inserts arbitrary or malformed data into the Session field of the packet header.
5. The target device fails to validate the Session identifier, granting the attacker an authenticated context.
6. Attacker sends follow-up command packets to interact with device functions (e.g., streaming, motor control, or rebooting).
7. The device executes the commands without requiring legitimate administrative credentials.

## Impact

Successful exploitation allows unauthenticated remote attackers to gain unauthorized access to live surveillance video, control physical camera hardware, activate audio, and cause denial-of-service through device reboots. This affects all Puwell IP Cameras running firmware versions 2.x through 4.x, potentially leading to unauthorized physical surveillance and manipulation of security infrastructure.

## Recommendation

Restrict both the TCP 23456 device-control service and TCP 34567 DebugShell service to explicitly authorized management systems, and prevent untrusted or internet ingress. Keep affected firmware 2.x through 4.x cameras in a restricted management network while obtaining vendor-confirmed remediation for each CVE. The cited CNA records do not name a fixed firmware version, so do not claim a particular release is patched. Verify the effective network policy for each exposed service.

## Related device-control scope

CVE-2026-61515 is a separate unauthenticated command-injection issue in the DebugShell interface of the same firmware families. The CNA identifies a separate control service on TCP port 34567. A service port is an exposure characteristic, not an indicator that a remote peer is malicious.
