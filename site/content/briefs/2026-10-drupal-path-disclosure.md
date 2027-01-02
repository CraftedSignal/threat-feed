---
brief_id: brief-2026-10-drupal-path-disclosure
event_id: brief-2026-10-drupal-path-disclosure
revision: 7
activity_at: "2027-01-02T13:23:50Z"
revision_history:
  - revision: 2
    at: "2027-01-02T03:08:45Z"
    checksum: sha256:961198e49ec4d641626927fbdc2530e1f5e270e846cb69afa95273cc95ce1c03
    summary: new product
    changed_fields:
      - affected_products
      - cve_verification
      - cves
      - lastmod
      - references
      - rules
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2024-45440
  - revision: 3
    at: "2027-01-02T07:19:51Z"
    checksum: sha256:7a4c780324a4d8498e741ad9dba74f8fcea4c0a4d61cdcee827383e5a1493ecc
    summary: added coverage for Drupal
    changed_fields:
      - action_plan
      - exploitation_evidence
      - lastmod
      - references
      - severity
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5171
  - revision: 4
    at: "2027-01-02T08:46:03Z"
    checksum: sha256:9b1ffaab08271c8f2a86ff8b4f3cadcbe92afe4d1a8e9e0174d406e0c73fb075
    summary: added coverage for Drupal
    changed_fields:
      - action_plan
      - lastmod
      - references
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5107
  - revision: 5
    at: "2027-01-02T12:04:59Z"
    checksum: sha256:e7570216a05a09d3f055f5d828ba6d508cd92c36bf068da94d77c78f21fc2170
    summary: added coverage for Drupal
    changed_fields:
      - action_plan
      - lastmod
      - references
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5104
  - revision: 6
    at: "2027-01-02T12:50:39Z"
    checksum: sha256:f794bc5a68b8a9e2f54ad44edff255a906cb33baa433815f1e7c253a767a6949
    summary: added coverage for Drupal
    changed_fields:
      - action_plan
      - lastmod
      - references
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5102
  - revision: 7
    at: "2027-01-02T13:23:50Z"
    checksum: sha256:c0a290e688408cb825e452e05c0c91ad8f43c6bd710f16ca522ba2133a01df94
    summary: added coverage for Drupal
    changed_fields:
      - action_plan
      - lastmod
      - references
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2022-1948
title: Full Path Disclosure Vulnerability in Drupal 11.x-dev
slug: 2026-10-drupal-path-disclosure
description: CVE-2024-45440 is a full path disclosure vulnerability in Drupal 11.x-dev allowing unauthenticated attackers to leak server-side filesystem paths via the authorize.php endpoint.
date: "2026-10-02T16:37:18Z"
lastmod: "2027-01-02T13:23:28Z"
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
cpes:
  - cpe:2.3:a:drupal:drupal:2023-05-09:*:*:*:*:*:*:*
tags:
  - vulnerability
  - drupal
  - reconnaissance
vendors:
  - Drupal
products:
  - Drupal
product_versions:
  - product: Drupal
    range: 11.x-dev
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1592
    technique_name: Gather Victim Host Information
    evidence: The flaw enables full path disclosure, allowing attackers to leak the absolute path of the configuration file to an unauthenticated remote attacker.
    confidence_band: high
cve_verification:
  CVE-2024-45440:
    status: verified
    source: nvd
    checked_at: 2027-01-02T03:07:14.045941702Z
cves:
  - id: CVE-2024-45440
    cvss: 5.3
    epss: 0.09269
    kev_status: "false"
references:
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-W0R1I0G1HT-CVE-2024-45440
  - https://nvd.nist.gov/vuln/detail/CVE-2024-45440
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5171
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5107
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5104
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5102
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2022-1948
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
    - Detection Engineering
    - Application Security
  immediate_actions:
    - action: Patch or remove vulnerable Drupal 11.x-dev installations
      owner: IT Operations
      due: 24h
      evidence: CVE-2024-45440 vulnerability notice
    - action: Inventory installed Drupal extensions and check for available updates.
      evidence: Ein Angreifer kann mehrere Schwachstellen in Drupal ausnutzen, um beliebigen Programmcode auszuführen...
    - action: Inventory all internal and external Drupal instances to prepare for upcoming patches.
      due: Within 48 hours
      evidence: Source states multiple vulnerabilities exist in Drupal requiring mitigation.
    - action: Inventory all Drupal instances across the organization to prepare for upcoming vendor patches.
      evidence: Ein entfernter, anonymer Angreifer kann eine Schwachstelle in Drupal ausnutzen, um Dateien zu manipulieren.
    - action: Inventory Drupal installations across the enterprise and monitor official Drupal security channels for patch releases.
      owner: Application Security
      evidence: Source advisory identifies Drupal as affected by a cross-site scripting vulnerability.
    - action: Inventory all Drupal installations within the organization and monitor official Drupal security channels for patched versions.
      evidence: Remote, authenticated or anonymous attacker can exploit multiple vulnerabilities in Drupal.
  enrichment_needed:
    - item: Confirmation of patches released by the Drupal community
      owner: CTI
      reason: To ensure permanent remediation
      evidence: Vulnerability analysis
    - item: Drupal Security Advisory details for WID-SEC-2026-5102
      owner: Vulnerability Management
      reason: Source notice lacks specific version numbers, fixed releases, and CVE identifiers.
      evidence: The source advisory only states that a vulnerability allows cross-site scripting.
  hunt_leads:
    - lead: Search logs for unusual access to /core/authorize.php
      technique_id: T1592
      data_needed:
        - webserver access logs
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: Exploit POC instructions
  mitigation_plan:
    - priority: immediate
      action: Restrict access to authorize.php at the web server level
      owner: IT Operations
      addresses: CVE-2024-45440
      evidence: Vulnerability analysis
    - priority: immediate
      action: Apply official patches or updates for vulnerable Drupal extensions as soon as released.
      addresses: Drupal
      evidence: Ein Angreifer kann mehrere Schwachstellen in Drupal ausnutzen...
    - priority: short_term
      action: Apply official Drupal security updates and patches immediately upon release by the vendor.
      addresses: Drupal
      evidence: Source indicates multiple vulnerabilities affecting Drupal.
    - priority: short_term
      action: Monitor Drupal advisory channels and apply security updates as soon as Drupal releases fixes for the file manipulation vulnerability.
      evidence: Ein entfernter, anonymer Angreifer kann eine Schwachstelle in Drupal ausnutzen, um Dateien zu manipulieren.
    - priority: medium_term
      action: Review user privileges and restrict content input permissions for untrusted users in Drupal.
      owner: Application Security
      addresses: Drupal instances
      evidence: Vulnerability requires authentication to execute the cross-site scripting attack.
    - priority: short_term
      action: Apply security updates for Drupal as soon as official patch releases become available.
      addresses: Multiple vulnerabilities in Drupal
      evidence: Multiple vulnerabilities in Drupal allowing data manipulation, cross-site scripting, denial of service, and arbitrary code execution.
  gaps:
    - Source lacks specific CVE identifiers and fixed release version strings.
    - Specific fixed version releases and individual CVE IDs are missing from the source notice.
updates:
  - at: "2027-01-02T07:18:18Z"
    level: L2
    summary: added coverage for Drupal
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5171
  - at: "2027-01-02T08:45:32Z"
    level: L1
    summary: added coverage for Drupal
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5107
  - at: "2027-01-02T12:04:21Z"
    level: L1
    summary: added coverage for Drupal
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5104
  - at: "2027-01-02T12:50:08Z"
    level: L1
    summary: added coverage for Drupal
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5102
  - at: "2027-01-02T13:23:28Z"
    level: L1
    summary: added coverage for Drupal
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2022-1948
---

## Overview

CVE-2024-45440 is a security vulnerability in Drupal 11.x-dev that enables an unauthenticated attacker to perform full path disclosure. The flaw resides within the `core/authorize.php` component. When the application attempts to process the `hash_salt` parameter, an improper execution of `file_get_contents` on a non-existent or misconfigured file can trigger an error response that reveals the absolute path of the Drupal installation on the underlying server. While the vulnerability is classified as medium severity (CVSS 5.3), the exposure of internal filesystem structures provides attackers with reconnaissance data that facilitates more complex, targeted attacks. Publicly available exploit scripts automate the discovery process, increasing the risk for organizations running development or pre-release versions of the Drupal core.

## Attack Chain

1. Attacker identifies a target server running Drupal 11.x-dev.
2. Attacker probes the endpoint `/core/authorize.php` to determine if it is reachable.
3. Attacker submits a specially crafted HTTP request targeting the `hash_salt` parameter.
4. The vulnerable `core/authorize.php` script triggers a `file_get_contents` operation on an invalid file path.
5. The application fails to handle the error properly, generating an error log that includes the full server-side path.
6. The server returns the path information in the HTTP response body to the attacker.
7. Attacker uses the disclosed path information to plan further reconnaissance or exploit attempts against the server infrastructure.

## Impact

Successful exploitation results in the leakage of sensitive internal filesystem paths. While not providing direct remote code execution, this information disclosure is a critical reconnaissance step. It allows adversaries to map server directory structures, facilitating the identification of configuration files, backup files, or other sensitive resources that could be targeted in secondary attacks. The vulnerability affects Drupal 11.x-dev versions.

## Recommendation

1. Identify and upgrade all instances of Drupal 11.x-dev to a patched, stable release that remediates this disclosure flaw.
2. Restrict public access to administrative and installation-related scripts, specifically `core/authorize.php`, if they are not required for normal site operation.
3. Deploy the webserver-level detection rule below to monitor for exploitation attempts against the `authorize.php` endpoint.
4. Review web access logs for 200/500 status codes originating from suspicious query strings containing `hash_salt`.
