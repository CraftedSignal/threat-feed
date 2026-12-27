---
brief_id: brief-2026-12-17-adobe-aem-security-bypass
event_id: brief-2026-12-17-adobe-aem-security-bypass
revision: 4
activity_at: "2026-12-17T18:44:34Z"
revision_history:
  - revision: 2
    at: "2026-12-17T18:44:34Z"
    checksum: sha256:a00510e4f2ea6412c0dc71fe3b9bdca051d184286555aefc68441f35e151e7e6
    summary: exploited:true; KEV CVE-2025-54249; added CVE-2025-54249; experience manager version <= 6.5.23.0
    changed_fields:
      - affected_products
      - cpes
      - cve_verification
      - cves
      - exploitation_evidence
      - lastmod
      - references
      - updates
    source_urls:
      - https://www.cve.org/CVERecord?id=CVE-2025-54249
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:65e51504c8e14fad26314a6da4aa5864efed8319ceaacc4c79624d46311557e4
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:dc083be73fd891c36ef7ec1313feded308c1369ac4b7889d803ba495e0ef32a8
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Adobe Experience Manager: Security bypass and information disclosure'
slug: 2026-12-adobe-aem-security-bypass
description: Adobe Experience Manager contains multiple vulnerabilities that can be exploited by a remote, authenticated attacker to bypass security measures and disclose sensitive information.
date: "2026-12-17T15:40:07Z"
lastmod: "2026-12-17T18:36:18Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-17T15:40:07Z"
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
  - cpe:2.3:a:adobe:experience_manager:*:*:*:*:-:*:*:*
  - cpe:2.3:a:adobe:experience_manager:*:*:*:*:aem_cloud_service:*:*:*
  - cpe:2.3:a:adobe:experience_manager:6.5:-:*:*:lts:*:*:*
  - cpe:2.3:a:adobe:experience_manager:6.5:sp1:*:*:lts:*:*:*
vendors:
  - Adobe
products:
  - Experience Manager
product_versions:
  - product: Experience Manager
    range: <= 6.5.23.0
cve_verification:
  CVE-2025-54249:
    status: verified
    source: nvd
    checked_at: 2026-12-17T18:36:17.738463365Z
cves:
  - id: CVE-2025-54249
    cvss: 6.5
    epss: 0.28867
    kev: true
    kev_status: "true"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2025-2011
  - https://www.cve.org/CVERecord?id=CVE-2025-54249
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Review the official Adobe security advisory and apply vendor-recommended patches for all affected Adobe Experience Manager instances.
      evidence: An authenticated, remote attacker can exploit these vulnerabilities to bypass security restrictions, resulting in the unauthorized disclosure of sensitive information.
updates:
  - at: "2026-12-17T18:36:18Z"
    level: L3
    summary: exploited:true; KEV CVE-2025-54249; added CVE-2025-54249; experience manager version <= 6.5.23.0
    sources:
      - cisa-kev
    source_urls:
      - https://www.cve.org/CVERecord?id=CVE-2025-54249
---

## Overview

Adobe has released security information regarding multiple vulnerabilities in Adobe Experience Manager. An authenticated, remote attacker can exploit these vulnerabilities to bypass security restrictions, resulting in the unauthorized disclosure of sensitive information.

## Recommendation

Inventory all instances of Adobe Experience Manager within the environment. Review the official Adobe Security Advisory (referenced below) for specific version applicability, affected product versions, and remediation steps. Monitor for anomalous administrative activity originating from authenticated sessions until patches are applied.
