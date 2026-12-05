---
brief_id: brief-2026-12-05-istiod-dos-ghsa-vwc3-94w5-r373
event_id: brief-2026-12-05-istiod-dos-ghsa-vwc3-94w5-r373
revision: 1
activity_at: "2026-12-05T02:09:04Z"
title: 'Istio: Istiod denial-of-service vulnerability (CVE-2026-145372)'
slug: 2026-12-istiod-dos-ghsa-vwc3-94w5-r373
description: When Kubernetes Gateway API support is disabled in Istio, a nil pointer dereference in istiod allows users with namespace-scoped permissions to trigger a persistent denial-of-service crash-loop.
date: "2026-12-05T02:09:04Z"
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
  validation_status: Ready for publication
cpes:
  - cpe:2.3:a:istio:istio:*:*:*:*:*:*:*:*
has_poc: true
vendors:
  - Istio
products:
  - istio
product_versions:
  - product: istio
    range: '>= 1.30.0, < 1.30.9'
  - product: istio
    range: '>= 1.31.0, < 1.31.5'
  - product: istio
    range: '>= 1.32.0, < 1.32.1'
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1498
    technique_name: Network Denial of Service
    evidence: Either path requires only namespace-scoped permissions and causes a mesh-wide istiod crash loop that continues after the attacker loses access, until the label or Gateway is removed.
cves:
  - id: CVE-2026-145372
    cvss: 7.7
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-vwc3-94w5-r373
  - https://cveawg.mitre.org/api/cve/CVE-2026-145372
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify pods with the 'gateway.networking.k8s.io/gateway-name' label and Istio Gateway resources with cross-namespace references.
      data_needed:
        - Kubernetes API audit logs
        - Istio resource manifests
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Adding the gateway.networking.k8s.io/gateway-name label to an injected workload pod crashes istiod... Separately, an Istio Gateway whose TLS credentialName references a Secret in another namespace crashes istiod.
  mitigation_plan:
    - priority: immediate
      action: Upgrade Istio to versions 1.30.9, 1.31.5, or 1.32.1.
      evidence: This issue is fixed in versions 1.30.9, 1.31.5, and 1.32.1.
---

## Overview

Istio control plane component 'istiod' is vulnerable to a nil pointer dereference crash-loop when 'PILOT_ENABLE_GATEWAY_API' is set to false. Attackers with namespace-scoped permissions can induce a service-wide crash, disrupting configuration propagation, certificate issuance, and validation webhooks. The vulnerability manifests through two distinct code paths that trigger the panic when processing pod labels or Istio Gateway resources.

## Impact

Successful exploitation causes a self-sustaining denial-of-service of the istiod service. While the control plane is down, the mesh loses critical management capabilities, including security-policy updates and sidecar injection. The crash persists after the attacker loses access until the offending label or Gateway resource is removed, or the flag is modified. No direct confidentiality or integrity impacts have been observed.

## Recommendation

- Update Istio to versions 1.30.9, 1.31.5, or 1.32.1 or later to fix the underlying nil pointer dereference.
- If patching is deferred, implement admission control policies to block the following triggers:
 - Block the 'gateway.networking.k8s.io/gateway-name' label on workload pods in all mesh namespaces.
 - Reject Istio 'Gateway' resources that contain cross-namespace references in 'credentialName', 'credentialNames', or 'caCertCredentialName' fields.
