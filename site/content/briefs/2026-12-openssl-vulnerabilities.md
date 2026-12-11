---
brief_id: brief-2026-12-01-openssl-vulnerabilities
event_id: brief-2026-12-01-openssl-vulnerabilities
revision: 3
activity_at: "2026-12-02T12:57:43Z"
revision_history:
  - revision: 2
    at: "2026-12-01T19:27:46Z"
    checksum: sha256:d27fbbb42158613d8bd0ff46327db543f4b350111595a21922f66e60654e6394
    summary: added CVE-2026-120667
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-120667
  - revision: 3
    at: "2026-12-02T12:57:43Z"
    checksum: sha256:0fc428bedf10a2bf946d7f2b920f6f5d9edf01d82487a42ead30d9a2f3119718
    summary: added coverage for OpenSSL
    changed_fields:
      - action_plan
      - lastmod
      - references
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4937
title: 'OpenSSL: Multiple security vulnerabilities'
slug: 2026-12-openssl-vulnerabilities
description: Multiple vulnerabilities in OpenSSL have been identified that could allow a remote, anonymous attacker to bypass security mechanisms, access confidential data, or perform a denial-of-service attack.
date: "2026-12-01T13:09:12Z"
lastmod: "2026-12-02T12:55:32Z"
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
  verdict: pass_with_fixes
cpes:
  - cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*
vendors:
  - OpenSSL
products:
  - OpenSSL
cve_verification:
  CVE-2026-120667:
    status: verified
    source: nvd
    checked_at: 2026-12-01T19:25:12.499748898Z
cves:
  - id: CVE-2026-120667
    cvss: 7.5
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4882
  - https://nvd.nist.gov/vuln/detail/CVE-2026-120667
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4937
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Inventory all software and infrastructure components utilizing OpenSSL
      owner: IT Operations
      due: 48h
      evidence: Source identifies OpenSSL as the vulnerable component.
  enrichment_needed:
    - item: CVE identifiers and affected version list
      owner: CTI
      reason: The current advisory lacks version-specific information required to scope the impact and apply patches.
      evidence: Source provides a general alert without specific CVE identifiers.
  mitigation_plan:
    - priority: immediate
      action: Patch or update OpenSSL to the latest secure version once released by the vendor.
      owner: IT Operations
      addresses: OpenSSL vulnerabilities identified in WID-SEC-2026-4882
      evidence: Source indicates multiple vulnerabilities require remediation.
    - priority: medium_term
      action: Patch OpenSSL once the vendor identifies affected releases and provides security updates.
      owner: IT Operations
      addresses: Undisclosed vulnerabilities in OpenSSL
      evidence: Standard security lifecycle management for software vulnerabilities.
updates:
  - at: "2026-12-01T19:25:12Z"
    level: L2
    summary: added CVE-2026-120667
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-120667
  - at: "2026-12-02T12:55:32Z"
    level: L1
    summary: added coverage for OpenSSL
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4937
---

## Overview

The German Federal Office for Information Security (BSI) has reported that OpenSSL is affected by multiple vulnerabilities. These flaws could allow a remote, unauthenticated attacker to bypass security mechanisms, access confidential information, or cause a denial-of-service (DoS) condition on affected systems.

## Recommendation

- Identify all systems and services in your environment that utilize the OpenSSL library.
- Monitor official security advisories from the OpenSSL Project and vendor distribution channels for specific patches, version updates, and security guidance.
- Ensure internal software inventory records are current to facilitate rapid patching once specific fixed versions are announced.
