---
brief_id: brief-2026-10-26-frappe-ssrf
event_id: brief-2026-10-26-frappe-ssrf
revision: 2
activity_at: "2026-12-15T14:39:22Z"
revision_history:
  - revision: 2
    at: "2026-12-15T14:39:22Z"
    checksum: sha256:926f8fed6ded8a2ded95caae6506bb6f18045e3a592c0fc9408f2192a3cde01a
    summary: poc_available
    changed_fields:
      - cve_verification
      - cves
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=BB1B8BC1-5E86-50AA-A023-6498BCA00540&utm_source=rss&utm_medium=rss
title: 'Frappe Builder: Server-side request forgery (CVE-2026-115717)'
slug: 2026-10-frappe-ssrf
description: Frappe Builder versions before 1.36.1 contain an SSRF vulnerability in the convert_to_webp endpoint, allowing authenticated users to probe internal infrastructure or exfiltrate sensitive data.
date: "2026-10-26T13:41:51Z"
lastmod: "2026-12-15T14:38:41Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "5"
  rating: A5
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Verified against NVD summary.
cpes:
  - cpe:2.3:a:frappe:frappe_builder:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=BB1B8BC1-5E86-50AA-A023-6498BCA00540&utm_source=rss&utm_medium=rss
vendors:
  - Frappe
products:
  - Frappe Builder
product_versions:
  - product: Frappe Builder
    range: < 1.36.1
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: A low-privilege authenticated user can supply an image_url pointing to an internal address or use DNS rebinding and open redirects to make the server fetch internal network resources or cloud metadata endpoints.
    confidence_band: high
cve_verification:
  CVE-2026-115717:
    status: verified
    source: nvd
    checked_at: 2026-12-15T14:38:41.470528345Z
cves:
  - id: CVE-2026-115717
    cvss: 7.7
    epss: 0.00424
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-115717
  - https://sploitus.com/exploit?id=BB1B8BC1-5E86-50AA-A023-6498BCA00540&utm_source=rss&utm_medium=rss
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Upgrade Frappe Builder to 1.36.1 or later
      owner: IT Operations
      due: 48h
      evidence: Frappe Builder versions before 1.36.1 contain a server-side request forgery vulnerability.
  hunt_leads:
    - lead: Identify suspicious GET requests to the 'convert_to_webp' endpoint containing private IP ranges or cloud metadata URLs in the 'image_url' parameter.
      technique_id: T1190
      data_needed:
        - Web server access logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An authenticated user can supply an image_url pointing to an internal address or use DNS rebinding and open redirects.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to 1.36.1
      owner: IT Operations
      addresses: CVE-2026-115717
      evidence: Frappe Builder versions before 1.36.1 contain a server-side request forgery vulnerability.
updates:
  - at: "2026-12-15T14:38:41Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=BB1B8BC1-5E86-50AA-A023-6498BCA00540&utm_source=rss&utm_medium=rss
---

## Overview
Frappe Builder versions prior to 1.36.1 are affected by a server-side request forgery (SSRF) vulnerability. The 'convert_to_webp' API endpoint fails to enforce necessary access controls and does not properly validate user-supplied URLs. An attacker with low-privilege authentication can trigger arbitrary GET requests from the server, which follows redirects without validating destination IPs. This can be exploited to reach internal network resources or cloud metadata services. The application may store the resulting image response in a world-readable file, facilitating data exfiltration.

## Impact
Successful exploitation allows authenticated low-privilege users to perform internal network reconnaissance or access sensitive cloud metadata services. Potential data exfiltration may occur if the server-side response is stored in an accessible public file.

## Recommendation
- Upgrade Frappe Builder to version 1.36.1 or later to apply necessary access controls and URL validation to the 'convert_to_webp' endpoint.
- Review access logs for the 'convert_to_webp' endpoint to identify patterns of abnormal internal network probing.
- Restrict the server's egress traffic to internal network ranges or cloud metadata endpoints (e.g., 169.254.169.254).
