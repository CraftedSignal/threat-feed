---
brief_id: brief-2026-12-05-istio-authorization-bypass-ghsa-w44g-8m76-8gc5
event_id: brief-2026-12-05-istio-authorization-bypass-ghsa-w44g-8m76-8gc5
revision: 2
activity_at: "2026-12-05T16:34:14Z"
revision_history:
  - revision: 2
    at: "2026-12-05T16:34:14Z"
    checksum: sha256:56f48f75ac28c33afed2616d2a806b08c9e8724e19e5455695cff1ef92d6ea75
    summary: poc_available
    changed_fields:
      - cve_verification
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=411C9DC3-1378-5221-B7C2-3293BAA7EE73&utm_source=rss&utm_medium=rss
title: 'Istio: AuthorizationPolicy method rule bypass (CVE-2026-144419)'
slug: 2026-12-istio-authorization-bypass-ghsa-w44g-8m76-8gc5
description: Istio contains a vulnerability in AuthorizationPolicy method rule matching that allows an attacker to bypass DENY or notMethods rules by changing the case of the HTTP method over HTTP/2 connections.
date: "2026-12-05T02:10:08Z"
lastmod: "2026-12-05T16:33:21Z"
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
  validation_status: All facts derived directly from provided primary evidence.
cpes:
  - cpe:2.3:a:istio:istio:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=411C9DC3-1378-5221-B7C2-3293BAA7EE73&utm_source=rss&utm_medium=rss
vendors:
  - Istio
products:
  - Istio
product_versions:
  - product: Istio
    range: 1.29.0-1.29.8, 1.30.0-1.30.5, 1.31.0-1.31.1
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1562.001
    technique_name: Disable or Modify Tools
    evidence: An AuthorizationPolicy DENY rule with methods (or an ALLOW rule with notMethods) is compiled to a case-sensitive :method matcher, allowing an attacker to avoid the rule.
    confidence_band: high
cve_verification:
  CVE-2026-144419:
    status: verified
    source: nvd
    checked_at: 2026-12-04T22:38:32.808104045Z
cves:
  - id: CVE-2026-144419
    cvss: 7.4
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-w44g-8m76-8gc5
  - https://cveawg.mitre.org/api/cve/CVE-2026-144419
  - https://sploitus.com/exploit?id=411C9DC3-1378-5221-B7C2-3293BAA7EE73&utm_source=rss&utm_medium=rss
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify HTTP/2 requests targeting services protected by AuthorizationPolicies that utilize non-standard case-sensitive HTTP methods (e.g., 'post', 'get', 'put') instead of the RFC-compliant uppercase format.
      technique_id: T1562.001
      data_needed:
        - Istio access logs
        - Envoy proxy logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An AuthorizationPolicy DENY rule with methods (or an ALLOW rule with notMethods) is compiled to a case-sensitive :method matcher; over HTTP/2, a request whose method differs only in case does not match the rule and is forwarded.
  mitigation_plan:
    - priority: immediate
      action: Upgrade Istio deployments to 1.29.9, 1.30.6, or 1.31.2.
      evidence: Patches are available in 1.29.9, 1.30.6 and 1.31.2.
    - priority: short_term
      action: Audit existing AuthorizationPolicy rules to replace DENY or notMethods rules with explicit ALLOW allow-lists.
      evidence: Use ALLOW policies with an explicit methods allow-list instead of DENY / notMethods rules.
  gaps:
    - No specific Sigma detection rules available for service mesh policy bypass logic.
updates:
  - at: "2026-12-05T16:33:21Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=411C9DC3-1378-5221-B7C2-3293BAA7EE73&utm_source=rss&utm_medium=rss
---

## Overview
Istio is vulnerable to a security policy bypass due to case-sensitive :method matching in AuthorizationPolicy rules. When using HTTP/2, an attacker can bypass DENY rules or notMethods (ALLOW) rules by using lowercase HTTP methods (e.g., "post" instead of "POST"). HTTP/1.1 is not impacted because its codec forces uppercase methods prior to policy evaluation. This issue affects Istio versions 1.29.0 through 1.29.8, 1.30.0 through 1.30.5, and 1.31.0 through 1.31.1.

## Impact
Successful exploitation allows an attacker to bypass authorization policies and reach backend microservices that should have been restricted, potentially leading to unauthorized access, data exposure, or modification of service state depending on the bypassed policy.

## Recommendation
- Upgrade to Istio versions 1.29.9, 1.30.6, or 1.31.2 or later to apply the fix.
- As a workaround, prioritize using ALLOW policies with an explicit methods allow-list instead of relying on DENY or notMethods rules, as case-mismatched methods will be rejected by the allow-list.
