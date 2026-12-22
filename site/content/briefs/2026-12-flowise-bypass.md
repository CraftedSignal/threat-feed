---
brief_id: brief-2026-12-15-flowise-bypass
event_id: brief-2026-12-15-flowise-bypass
revision: 2
activity_at: "2026-12-22T01:30:18Z"
revision_history:
  - revision: 2
    at: "2026-12-22T01:30:18Z"
    checksum: sha256:e8057b012750e5dfbd669a939acf0e5d38fd2896f6bdc861d951e7fe69cc0e60
    summary: added CVE-2026-156574
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-156574
title: 'Flowise: Security control bypass vulnerability'
slug: 2026-12-flowise-bypass
description: A vulnerability in Flowise allows a remote, authenticated attacker to bypass security controls and manipulate files.
date: "2026-12-15T16:04:15Z"
lastmod: "2026-12-22T01:21:44Z"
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
  likelihood: roughly even chance
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:flowise:flowise:*:*:*:*:*:*:*:*
vendors:
  - Flowise
products:
  - Flowise
cve_verification:
  CVE-2026-156574:
    status: verified
    source: nvd
    checked_at: 2026-12-22T01:21:44.601573824Z
cves:
  - id: CVE-2026-156574
    cvss: 7.6
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5295
  - https://nvd.nist.gov/vuln/detail/CVE-2026-156574
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Monitor Flowise audit logs for unexpected file write or modification operations initiated by non-privileged or suspicious authenticated user accounts.
      data_needed:
        - Flowise application logs
        - System-level file change audit logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: A remote, authenticated attacker can exploit a vulnerability in Flowise to manipulate files.
  mitigation_plan:
    - priority: short_term
      action: Implement strict access control for all authenticated users of Flowise.
      owner: Identity and Access Management Team
      evidence: The flaw requires an authenticated attacker to proceed.
updates:
  - at: "2026-12-22T01:21:44Z"
    level: L2
    summary: added CVE-2026-156574
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-156574
---

## Overview
A vulnerability in Flowise has been identified that permits a remote, authenticated attacker to circumvent established security controls. Successful exploitation enables the unauthorized manipulation of files within the application environment. The BSI notes this issue as a moderate risk. No CVE identifier or specific affected version information was provided in the source announcement.

## Impact
Exploitation of this vulnerability may allow an authenticated attacker to compromise file integrity, potentially leading to unauthorized modifications or data access within the application.

## Recommendation
- Audit and restrict access to Flowise instances, ensuring only authorized personnel have authentication credentials.
- Review BSI and vendor advisories for forthcoming patch information or configuration guidance to remediate the security bypass.
- Monitor administrative activity logs for unexpected file modification attempts or unauthorized access patterns initiated by authenticated users.
