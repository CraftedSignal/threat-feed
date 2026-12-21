---
brief_id: brief-2026-10-23-pillow-vulnerabilities
event_id: brief-2026-10-23-pillow-vulnerabilities
revision: 5
activity_at: "2026-12-21T19:51:57Z"
revision_history:
  - revision: 2
    at: "2026-10-23T14:58:59Z"
    checksum: sha256:ed39559427fdd91b760fa45b0379d8241666117be2ee030bba748ffb8335d193
    summary: poc_available
    changed_fields:
      - affected_products
      - affected_vendors
      - cpes
      - cves
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=50A08BE3-5B9D-56F1-AB76-8E844B7BA00D&utm_source=rss&utm_medium=rss
  - revision: 3
    at: "2026-10-29T19:55:25Z"
    checksum: sha256:37c974a2d2957d19258b10ef3e7f7325f93ef818cac8ee551f976ce2e2d670c9
    summary: new product
    changed_fields:
      - affected_products
      - claim_state
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://github.com/advisories/GHSA-mrfp-p49p-3hf2
  - revision: 4
    at: "2026-12-21T19:51:57Z"
    checksum: sha256:a5ec9c9634e0f917bbaf6bdd7edb1396fce12caaf29d859a2f43bc0c75574bad
    summary: new product
    changed_fields:
      - affected_products
      - claim_state
      - content
      - lastmod
      - poc_references
      - references
      - summary
    source_urls:
      - https://github.com/advisories/GHSA-mrfp-p49p-3hf2
  - revision: 5
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:1f123000c859a81b3cf8e0df9ee9e54c240fb138315b027085f440d57385656f
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Pillow: Remote Code Execution and Memory Vulnerabilities'
slug: 2026-10-pillow-vulnerabilities
description: Pillow has processing-specific memory corruption and conditional Ghostscript argument-injection risks. The three cited advisories are fixed in 13.0.0.
date: "2026-10-23T10:36:51Z"
lastmod: "2026-12-21T19:51:28Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: not_observed
  source_url: https://thehackernews.com/2026/10/critical-flaw-in-pythons-popular-pillow.html
  observed_at: "2026-10-23T00:00:00Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:python:pillow:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://github.com/python-pillow/Pillow/security/advisories/GHSA-332p-7hrc-92wf
  - https://github.com/python-pillow/Pillow/security/advisories/GHSA-8g5g-8vmr-9782
  - https://github.com/python-pillow/Pillow/security/advisories/GHSA-w889-685w-c8fh
vendors:
  - Python
products:
  - Pillow
product_versions:
  - product: Pillow
    range: < 13.0.0
cves:
  - id: CVE-2026-112393
    cvss: 9.8
    epss: 0.01019
    kev_status: "false"
  - id: CVE-2026-112403
    cvss: 9.8
    epss: 0.01711
    kev_status: "false"
  - id: CVE-2026-112900
    cvss: 9.8
    epss: 0.01303
    kev_status: "false"
references:
  - https://thehackernews.com/2026/10/critical-flaw-in-pythons-popular-pillow.html
  - https://sploitus.com/exploit?id=50A08BE3-5B9D-56F1-AB76-8E844B7BA00D&utm_source=rss&utm_medium=rss
  - https://github.com/advisories/GHSA-mrfp-p49p-3hf2
  - https://www.cve.org/CVERecord?id=CVE-2026-112393
  - https://github.com/python-pillow/Pillow/security/advisories/GHSA-332p-7hrc-92wf
  - https://www.cve.org/CVERecord?id=CVE-2026-112403
  - https://github.com/python-pillow/Pillow/security/advisories/GHSA-8g5g-8vmr-9782
  - https://www.cve.org/CVERecord?id=CVE-2026-112900
  - https://github.com/python-pillow/Pillow/security/advisories/GHSA-w889-685w-c8fh
  - https://nvd.nist.gov/vuln/detail/CVE-2026-112393
  - https://nvd.nist.gov/vuln/detail/CVE-2026-112403
  - https://nvd.nist.gov/vuln/detail/CVE-2026-112900
updates:
  - at: "2026-10-23T14:57:44Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=50A08BE3-5B9D-56F1-AB76-8E844B7BA00D&utm_source=rss&utm_medium=rss
  - at: "2026-10-29T19:52:56Z"
    level: L1
    summary: new product
    sources:
      - ghsa
    source_urls:
      - https://github.com/advisories/GHSA-mrfp-p49p-3hf2
---

## Scope

These three Pillow vulnerabilities have different processing conditions. They do not establish that every image operation or filename leads to code execution.

- **CVE-2026-112393:** affects Pillow >= 2.0.0 and < 13.0.0 when saving compressed TIFF through libtiff to an in-memory or other no-fileno output destination. The vendor describes heap corruption and disclosure of uninitialized memory; its demonstrated crash does not establish code execution.
- **CVE-2026-112403:** affects Pillow < 13.0.0 in the 8-bit lossless (SOF3) JPEG scaled-decoding path when downscaling is requested, such as draft()/thumbnail(), on a build linked to libjpeg-turbo 3.x. The ordinary later decoder exception does not mean corruption was prevented. The vendor describes memory writes, not a demonstrated Windows shell or completed intrusion.
- **CVE-2026-112900:** affects Pillow >= 2.6.0 and < 13.0.0 in the Ghostscript EPS-processing path. The source describes argument injection; code execution requires the additional attacker-controlled file and environmental conditions documented by the vendor. A filename alone is not proof of that outcome.

The retained 9.8 CVSS 3.1 values are NVD assessments. The GitHub CNA separately supplies CVSS 4.0/9.2 assessments; these different score versions must not be interchanged or converted by inference.

## Recommendation

Upgrade Pillow to 13.0.0 or a newer fixed release and rebuild or redeploy applications that bundle the library. Verify the effective runtime version. Review each advisory against the application's actual TIFF output, JPEG decoding and Ghostscript processing paths; inventory alone does not remediate an affected deployment.
