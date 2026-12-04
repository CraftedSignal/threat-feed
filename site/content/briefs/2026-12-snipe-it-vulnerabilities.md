---
brief_id: brief-2026-12-04-snipe-it-vulnerabilities
event_id: brief-2026-12-04-snipe-it-vulnerabilities
revision: 2
activity_at: "2026-12-04T18:42:54Z"
revision_history:
  - revision: 2
    at: "2026-12-04T18:42:54Z"
    checksum: sha256:7f830ddc75993592e0b064b961aa4f153c78e9a67c541034c49905abba331223
    summary: added CVE-2026-145088; snipe-it version >= 8.8.0, < 8.8.1
    changed_fields:
      - affected_products
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-145088
title: 'Snipe-IT: Multiple vulnerabilities'
slug: 2026-12-snipe-it-vulnerabilities
description: Multiple vulnerabilities in Snipe-IT allow attackers to bypass access controls, perform account takeover, escalate privileges, disclose or manipulate data, perform XSS, or cause a denial-of-service condition.
date: "2026-12-04T14:00:10Z"
lastmod: "2026-12-04T18:41:33Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Content is verified against the provided BSI advisory. No concrete attacker behavior or IOCs were provided; therefore, no Sigma rules are generated.
cpes:
  - cpe:2.3:a:snipe_it:snipe_it:*:*:*:*:*:*:*:*
vendors:
  - Snipe-IT
products:
  - Snipe-IT
product_versions:
  - product: Snipe-IT
    range: < 8.8.1
  - product: Snipe-IT
    range: '>= 8.8.0, < 8.8.1'
cve_verification:
  CVE-2026-145088:
    status: verified
    source: nvd
    checked_at: 2026-12-04T18:41:33.769293364Z
cves:
  - id: CVE-2026-145088
    cvss: 8.1
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5008
  - https://nvd.nist.gov/vuln/detail/CVE-2026-145088
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all instances of Snipe-IT and verify patch levels against the vendor advisory.
      owner: IT Operations
      due: 48h
      evidence: Source notes multiple vulnerabilities require remediation.
  hunt_leads:
    - lead: Investigate web access logs for sudden, high-frequency spikes in requests (indicative of DoS) or suspicious payloads in query strings or POST bodies (indicative of XSS or injection).
      data_needed:
        - Web server access logs (e.g., IIS, Nginx, Apache)
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Source identifies potential DoS and XSS vectors.
  mitigation_plan:
    - priority: immediate
      action: Apply the latest security patches provided by Snipe-IT.
      owner: IT Operations
      addresses: Multiple vulnerabilities
      evidence: Source identifies multiple vulnerabilities in Snipe-IT.
updates:
  - at: "2026-12-04T18:41:33Z"
    level: L2
    summary: added CVE-2026-145088; snipe-it version >= 8.8.0, < 8.8.1
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-145088
---

## Overview

Multiple security vulnerabilities have been identified in Snipe-IT. Successful exploitation by an unauthenticated or authenticated attacker can result in access control bypass, account takeover, unauthorized escalation to superuser privileges, sensitive data disclosure and manipulation, cross-site scripting (XSS), or a denial-of-service (DoS) condition.

## Recommendation

- Immediately review the official Snipe-IT security advisories to identify affected versions and apply the corresponding patches as recommended by the vendor.
- Audit user roles and permissions within the Snipe-IT application for signs of unauthorized privilege escalation or unexpected superuser assignments.
- Monitor web server logs for anomalous patterns such as high-frequency requests to specific endpoints (potential DoS) or unusual query parameters (potential XSS or injection attempts).
