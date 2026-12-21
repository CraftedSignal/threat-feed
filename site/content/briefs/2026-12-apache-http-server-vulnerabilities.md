---
brief_id: brief-2026-12-10-apache-http-server-vulnerabilities
event_id: brief-2026-12-10-apache-http-server-vulnerabilities
revision: 4
activity_at: "2026-12-17T03:02:14Z"
revision_history:
  - revision: 2
    at: "2026-12-15T11:13:20Z"
    checksum: sha256:dc37545169246cadf778fc014a043d232d4a603dc58c28f9eecc2b73b5525d3d
    summary: added CVE-2024-38474
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2024-38474
  - revision: 3
    at: "2026-12-17T03:02:14Z"
    checksum: sha256:fed098bca25d6d4ae10ad05b92625bb369eb7ea7d9781361ccfd44cfefc928bd
    summary: exploited:true; KEV CVE-2024-38474
    changed_fields:
      - cves
      - exploitation_evidence
      - lastmod
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 4
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:09afcc663ac3aef6c18cd0376df5d7eb85d361c2b5bfe0f03131fbe814586a66
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Apache HTTP Server: Multiple vulnerabilities'
slug: 2026-12-apache-http-server-vulnerabilities
description: The Apache HTTP Server is affected by multiple vulnerabilities that may allow a remote attacker to bypass security measures, manipulate or delete files, cause a denial-of-service, or execute arbitrary code.
date: "2026-12-10T12:35:31Z"
lastmod: "2026-12-17T03:01:18Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-16T00:00:00Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: no_atomic_mapping
cpes:
  - cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*
  - cpe:2.3:o:netapp:clustered_data_ontap:9.0:*:*:*:*:*:*:*
vendors:
  - Apache
products:
  - HTTP Server
cve_verification:
  CVE-2024-38474:
    status: verified
    source: nvd
    checked_at: 2026-12-11T17:57:56.959654337Z
cves:
  - id: CVE-2024-38474
    cvss: 9.8
    epss: 0.04449
    kev: true
    kev_status: "true"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5165
  - https://nvd.nist.gov/vuln/detail/CVE-2024-38474
action_plan:
  priority: elevated
  immediate_actions:
    - action: Inventory all Apache HTTP Server deployments across the environment.
      due: Immediately
    - action: Subscribe to the official Apache HTTP Server security mailing list to receive patch notifications as soon as they are released.
      due: Immediately
  mitigation_plan:
    - priority: medium_term
      action: Review web server configuration to follow the principle of least privilege, ensuring the process account has minimal filesystem access.
      evidence: The source identifies file manipulation and deletion as a possible impact of exploitation.
updates:
  - at: "2026-12-11T17:57:57Z"
    level: L2
    summary: added CVE-2024-38474
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2024-38474
  - at: "2026-12-17T03:01:18Z"
    level: L3
    summary: exploited:true; KEV CVE-2024-38474
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview
The BSI has reported multiple vulnerabilities affecting the Apache HTTP Server. Successful exploitation of these flaws may enable a remote attacker to bypass security controls, manipulate or delete files, induce a denial-of-service state, or potentially execute arbitrary code. The advisory currently lacks specific CVE identifiers, affected version ranges, and remediation details.

## Recommendation
- Monitor official Apache security advisories for the release of patches addressing these vulnerabilities.
- Perform an inventory of all Apache HTTP Server instances across the infrastructure to prepare for upcoming remediation efforts.
- Apply security best practices by limiting the permissions of the user account running the Apache process to the minimum required level.
