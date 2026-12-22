---
brief_id: brief-2026-12-16-dell-secure-connect-gateway-vulns
event_id: brief-2026-12-16-dell-secure-connect-gateway-vulns
revision: 2
activity_at: "2026-12-22T22:12:30Z"
revision_history:
  - revision: 2
    at: "2026-12-22T22:12:30Z"
    checksum: sha256:32caed1ae6db4de505dbf152b44b2cf7a16f4503db6da6e4507e02810a89f1b4
    summary: severity → high; added CVE-2026-143888; secure connect gateway version SCG
    changed_fields:
      - affected_products
      - content
      - cpes
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - severity
      - summary
      - title
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-143888
title: 'Dell Secure Connect Gateway: Missing authentication for critical functionality (CVE-2026-143888)'
slug: 2026-12-dell-secure-connect-gateway-vulns
description: Dell Secure Connect Gateway (SCG) 5.0 Appliance, in versions prior to 5.38.00.14, contains a missing authentication for critical functionality vulnerability that may result in information exposure.
date: "2026-12-16T22:08:20Z"
lastmod: "2026-12-22T21:47:10Z"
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
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:dell:secure_connect_gateway:*:*:*:*:*:*:*:*
vendors:
  - Dell
products:
  - Secure Connect Gateway
  - Secure Connect Gateway (SCG)
cves:
  - id: CVE-2026-143888
    cvss: 7.4
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5247
  - https://nvd.nist.gov/vuln/detail/CVE-2026-143888
  - https://cveawg.mitre.org/api/cve/CVE-2026-143888
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Inventory Dell Secure Connect Gateway instances and monitor official Dell security channels for patch deployment guidance
      evidence: Source advisory indicates multiple vulnerabilities affecting this product.
updates:
  - at: "2026-12-22T21:47:10Z"
    level: L2
    summary: severity → high; added CVE-2026-143888; secure connect gateway version SCG
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-143888
---

## Overview
Dell Secure Connect Gateway (SCG) 5.0 Appliance, in versions prior to 5.38.00.14, contains a missing authentication for critical functionality vulnerability. 

## Impact
The vulnerability is assigned a CVSS v3.1 base score of 7.4 (High). An unauthenticated attacker with remote access could potentially exploit this vulnerability, leading to Information exposure.

## Recommendation
- Identify installed versions of the Dell Secure Connect Gateway (SCG) 5.0 Appliance.
- As the provided source data does not confirm the availability of a specific remediation, verify the installed branch against current vendor guidance.
