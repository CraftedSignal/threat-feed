---
brief_id: brief-2026-12-05-istio-mtls-bypass-ghsa-rr2c-p22p-6r9r
event_id: brief-2026-12-05-istio-mtls-bypass-ghsa-rr2c-p22p-6r9r
revision: 1
activity_at: "2026-12-05T02:09:30Z"
title: 'Istio: Ambient mode mTLS bypass via PeerAuthentication bug (CVE-2026-145364)'
slug: 2026-12-istio-mtls-bypass-ghsa-rr2c-p22p-6r9r
description: A boolean operator-precedence error in Istio's ambient mode incorrectly skips port-level mTLS enforcement, allowing plaintext traffic on ports explicitly configured for STRICT mTLS.
date: "2026-12-05T02:09:30Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:istio:istio:*:*:*:*:*:*:*:*
has_poc: true
vendors:
  - istio
products:
  - istio
cves:
  - id: CVE-2026-145364
    cvss: 8.2
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-rr2c-p22p-6r9r
  - https://cveawg.mitre.org/api/cve/CVE-2026-145364
---

## Overview
A boolean operator-precedence bug in the convertPeerAuthentication() function (pilot/pkg/serviceregistry/ambient/authorization.go) in Istio ambient mode causes the system to silently drop port-level STRICT mTLS enforcement. This occurs when a mesh-wide (root namespace) PeerAuthentication policy is set to STRICT and a workload-level PeerAuthentication is configured with mtls.mode: PERMISSIVE or DISABLE while defining a specific port as portLevelMtls: STRICT. The logic fails to generate the necessary DENY policy for ztunnel when the namespace lacks a STRICT policy, causing ztunnel to accept plaintext traffic on the port. Sidecar mode is not affected.

## Impact
Unauthorized plaintext traffic can be sent to services on ports configured to require mTLS, bypassing intended security controls.

## Recommendation
Upgrade Istio to version 1.30.8 or 1.31.4 or later. If an immediate upgrade is not possible, workarounds include setting the workload-level PeerAuthentication mtls.mode to STRICT (using portLevelMtls with PERMISSIVE only for plaintext ports) or adding a namespace-level STRICT PeerAuthentication policy in the affected namespace.
