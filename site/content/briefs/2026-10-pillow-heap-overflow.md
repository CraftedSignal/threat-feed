---
brief_id: brief-2026-10-20-pillow-heap-overflow
event_id: brief-2026-10-20-pillow-heap-overflow
revision: 4
activity_at: "2026-12-21T19:49:49Z"
revision_history:
  - revision: 2
    at: "2026-10-23T11:37:55Z"
    checksum: sha256:502ba9cadfc22b9401a14596320d4b671a749058a54be39f1ed1a27d503e764f
    summary: poc_available; added CVE-2026-112403; pillow version < 13.0.0
    changed_fields:
      - action_plan
      - affected_products
      - cpes
      - cves
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=79817203-79D8-5F7D-8F84-E8EF827B1B5C&utm_source=rss&utm_medium=rss
  - revision: 3
    at: "2026-12-21T19:49:49Z"
    checksum: sha256:a55cce8208d3b237b0d09825c7ecec463f6c1ba0de7a29a10bb3f5ea9d866514
    summary: poc_available; added CVE-2026-112403; pillow version < 13.0.0
    changed_fields:
      - action_plan
      - content
      - cves
      - lastmod
      - poc_references
      - priority
      - priority_score
      - priority_signals
      - references
      - ttps
    source_urls:
      - https://sploitus.com/exploit?id=79817203-79D8-5F7D-8F84-E8EF827B1B5C&utm_source=rss&utm_medium=rss
  - revision: 4
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:b070d239345f77d4b5d96c4af72735a1d67f2191ec35d649409dd6fab3104b15
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Pillow: Heap buffer overflow in ImagingJpegDecode'
slug: 2026-10-pillow-heap-overflow
description: A heap-based buffer overflow in Pillow’s ImagingJpegDecode function occurs when processing lossless (SOF3) JPEG files, leading to out-of-bounds memory writes during scanline decompression.
date: "2026-10-20T23:53:08Z"
lastmod: "2026-12-21T19:49:16Z"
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
  likelihood: likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:python_pillow:pillow:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://github.com/python-pillow/Pillow/security/advisories/GHSA-8g5g-8vmr-9782
tags:
  - image-processing
  - memory-corruption
  - heap-overflow
vendors:
  - python-pillow
products:
  - Pillow
product_versions:
  - product: Pillow
    range: < 13.0.0
cves:
  - id: CVE-2026-112403
    cvss: 9.8
    epss: 0.01711
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-8g5g-8vmr-9782
  - https://sploitus.com/exploit?id=79817203-79D8-5F7D-8F84-E8EF827B1B5C&utm_source=rss&utm_medium=rss
  - https://www.cve.org/CVERecord?id=CVE-2026-112403
  - https://github.com/python-pillow/Pillow/security/advisories/GHSA-8g5g-8vmr-9782
  - https://nvd.nist.gov/vuln/detail/CVE-2026-112403
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Patch Pillow to 13.0.0 or later
      owner: IT Operations
      due: 48h
  mitigation_plan:
    - priority: immediate
      action: Upgrade Pillow to 13.0.0 or later
      owner: IT Operations
      addresses: Pillow
updates:
  - at: "2026-10-23T11:37:05Z"
    level: L2
    summary: poc_available; added CVE-2026-112403; pillow version < 13.0.0
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=79817203-79D8-5F7D-8F84-E8EF827B1B5C&utm_source=rss&utm_medium=rss
---

## Scope

CVE-2026-112403 is a Pillow heap-buffer overflow in lossless JPEG scaled decoding. The vendor-supported path requires an 8-bit lossless (SOF3) JPEG, requested downscaling such as draft() or thumbnail(), and a Pillow build linked to libjpeg-turbo 3.x. It is not a claim that every Pillow image operation or every library build is affected by this path.

## Impact

The decoder can write beyond the allocated image buffer before reporting its geometry error. A later OSError does not establish that memory corruption was prevented. The cited primary advisory establishes corruption and crash behavior; it does not demonstrate Windows shell execution or an observed intrusion.

## Recommendation

Upgrade Pillow to 13.0.0 or a newer fixed release and rebuild or redeploy applications that bundle it. Verify the effective runtime dependency and linked image library. Treat image-decoder failures as investigation artifacts, not as proof of exploitation or a validated CVE-specific detector.
