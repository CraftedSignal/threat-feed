---
brief_id: brief-2026-12-05-istio-istiod-dos-ghsa-7p2q-4xvg-vxc6
event_id: brief-2026-12-05-istio-istiod-dos-ghsa-7p2q-4xvg-vxc6
revision: 1
activity_at: "2026-12-05T02:10:16Z"
title: 'Istio: istiod control plane denial of service (CVE-2026-144420)'
slug: 2026-12-istio-istiod-dos-ghsa-7p2q-4xvg-vxc6
description: A vulnerability in Istio ambient mode allows an authenticated user to crash the istiod control plane by creating a conflicting ServiceEntry resource that targets an IP-addressed waypoint.
date: "2026-12-05T02:10:16Z"
type: advisory
types:
  - advisory
severities:
  - low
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
  - cpe:2.3:a:istio:istio:*:*:*:*:*:*:*:*
has_poc: true
vendors:
  - Istio
products:
  - Istio
product_versions:
  - product: Istio
    range: '>= 1.29.0, < 1.29.9'
  - product: Istio
    range: '>= 1.30.0, < 1.30.6'
  - product: Istio
    range: '>= 1.31.0, < 1.31.2'
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1498
    technique_name: Network Denial of Service
    evidence: A ServiceEntry that claims an IP-addressed waypoint's address crashes istiod mesh-wide (ambient mode) and it crash-loops until the ServiceEntry is removed.
cves:
  - id: CVE-2026-144420
    cvss: 7.7
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-7p2q-4xvg-vxc6
  - https://cveawg.mitre.org/api/cve/CVE-2026-144420
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify ServiceEntry resources that utilize IP addresses matching current infrastructure IP-addressed waypoints.
      data_needed:
        - Kubernetes API audit logs
        - Istio configuration state
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A ServiceEntry with spec.addresses set to the waypoint ClusterIP, in any namespace, creates the collision.
  mitigation_plan:
    - priority: immediate
      action: Upgrade Istio to 1.29.9, 1.30.6, or 1.31.2.
      addresses: CVE-2026-144420
      evidence: Fixes are available in 1.29.9, 1.30.6 and 1.31.2
---

## Overview

Istio in ambient mode is susceptible to a denial-of-service (DoS) vulnerability (CVE-2026-144420) affecting the istiod control plane. When configured to use IP-addressed waypoints, the control plane's RegisterEdsShim resolves waypoint ownership using a service index that lacks namespace constraints. An authenticated user with permission to create ServiceEntry resources can trigger a panic by creating a ServiceEntry whose spec.addresses value matches the ClusterIP of an existing waypoint. This panic causes the istiod process to enter a continuous crash-loop until the offending resource is removed. During this period, the entire service mesh loses the ability to perform configuration distribution and certificate rotation.

## Impact

A tenant user with ServiceEntry-create permissions within their own namespace can trigger a mesh-wide denial of service. The collision crosses namespace boundaries, resulting in the instability of the istiod control plane and failure of core mesh operations.

## Recommendation

- Update Istio to versions 1.29.9, 1.30.6, or 1.31.2 to resolve the crash condition.
- If patching is not immediately feasible, consider the following mitigations:
 - Identify and delete any ServiceEntry resources that collide with the IP addresses of deployed waypoints.
 - Implement stricter RBAC policies to restrict who can create ServiceEntry resources.
 - Migrate from IP-addressed waypoints to hostname-addressed waypoints, which are not susceptible to this specific address collision.
