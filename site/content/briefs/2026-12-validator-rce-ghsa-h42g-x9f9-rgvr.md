---
brief_id: brief-2026-12-28-validator-rce-ghsa-h42g-x9f9-rgvr
event_id: brief-2026-12-28-validator-rce-ghsa-h42g-x9f9-rgvr
revision: 4
activity_at: "2026-12-29T18:41:37Z"
revision_history:
  - revision: 2
    at: "2026-12-29T13:49:47Z"
    checksum: sha256:8d9fcac09fdafae04cbfe86737229f4c4a449db948bb0dbfd453c149638afba8
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 3
    at: "2026-12-29T18:41:37Z"
    checksum: sha256:74029af56d74cb8aee045e1959fadf5fd4c5e5068801359e9cb05df9a535a833
    summary: exploited:true; KEV CVE-2026-161211
    changed_fields:
      - affected_products
      - cve_verification
      - cves
      - exploitation_evidence
      - lastmod
      - priority_score
      - references
      - updates
    source_urls:
      - https://www.cve.org/CVERecord?id=CVE-2026-161211
  - revision: 4
    at: "2026-12-31T12:53:03Z"
    checksum: sha256:418817c8b25058ab5f7d247dd6d9b8d3eb8b975c78f32187414c74753d981610
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Validator remote code execution via schema parameter (CVE-2026-161211)
slug: 2026-12-validator-rce-ghsa-h42g-x9f9-rgvr
description: The Nu Html Checker (vnu) web service is vulnerable to unauthenticated remote code execution and local file disclosure through improper validation of user-supplied schema URLs.
date: "2026-12-28T22:58:02Z"
lastmod: "2026-12-29T18:40:38Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-28T22:58:02Z"
  confidence: high
source_assessment: {}
cpes:
  - cpe:2.3:a:nu.validator:validator:*:*:*:*:*:*:*:*
  - cpe:2.3:a:validator:validator:*:*:*:*:*:*:*:*
  - cpe:2.3:a:validator:vnu-jar:*:*:*:*:*:*:*:*
vendors:
  - validator
products:
  - Nu.Validator
  - nu.validator:validator
  - validator
  - vnu-jar
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: When the checker runs as a web service an unauthenticated request can run arbitrary commands on the server.
cve_verification:
  CVE-2026-161211:
    status: verified
    source: nvd
    checked_at: 2026-12-29T18:40:38.806070109Z
cves:
  - id: CVE-2026-161211
    cvss: 9.8
    epss: 0.06258
    kev: true
    kev_status: "true"
references:
  - https://github.com/advisories/GHSA-h42g-x9f9-rgvr
  - https://cveawg.mitre.org/api/cve/CVE-2026-161211
  - https://www.cve.org/CVERecord?id=CVE-2026-161211
action_plan:
  hunt_leads:
    - lead: Identify requests to the validator web service that contain 'schema' or 'preset' parameters with non-whitelisted URLs or malicious patterns (e.g., 'data:' URLs or local path traversal attempts) in query strings or POST bodies.
      technique_id: T1190
      data_needed:
        - web_server_access_logs
        - http_request_body_inspection
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: When the checker runs as a web service an unauthenticated request can run arbitrary commands on the server via 'schema' and 'preset' parameters that accept arbitrary URLs, including 'data:' URLs.
updates:
  - at: "2026-12-29T18:40:38Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-161211
    sources:
      - cisa-kev
    source_urls:
      - https://www.cve.org/CVERecord?id=CVE-2026-161211
---

## Overview
The Nu Html Checker (vnu) web-service deployments (including nu.validator.servlet.Main, vnu.war, and the Docker image) are vulnerable to unauthenticated remote code execution and local file disclosure. The service accepts untrusted schema locations through the schema and preset request parameters, which the checker then fetches and compiles. When processing Schematron schemas, the bundled Saxon 9.1 library allows arbitrary Java method execution via reflexive extension functions and local file access via unparsed-text().

## Impact
An unauthenticated remote attacker can execute commands with the privileges of the checker service account or disclose any local file readable by that account. The nu.validator:validator Maven artifact, which uses the Saxon-HE dependency, blocks command execution but remains susceptible to local file disclosure.

## Recommendation
- Upgrade to version 26.12.22 or later. Note that the fixed version is not yet available on Maven Central; for the nu.validator:validator artifact, use the vnu.jar from the GitHub release instead.
- If an upgrade cannot be performed immediately, prevent the service from being exposed to untrusted clients or use a reverse proxy to reject requests where the schema or preset parameters are non-empty and do not match values in the service presets file, ensuring this covers both query strings and multipart/form-data POST bodies.
- If a public instance was reachable, treat the service as potentially compromised, audit access logs for non-authorized schema/preset values, and rotate all credentials accessible to the checker's service account. Additionally, ensure the checker cannot reach internal network services.
