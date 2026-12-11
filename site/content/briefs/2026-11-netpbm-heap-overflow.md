---
brief_id: brief-2026-11-02-netpbm-heap-overflow
event_id: brief-2026-11-02-netpbm-heap-overflow
revision: 4
activity_at: "2026-11-30T21:04:42Z"
revision_history:
  - revision: 2
    at: "2026-11-02T15:52:01Z"
    checksum: sha256:1d208c02a3bd5a686dedc3d73f981df276ff199dc9ff3145964089b0f22f2219
    summary: added CVE-2026-120435
    changed_fields:
      - claim_state
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-120435
  - revision: 3
    at: "2026-11-30T13:35:12Z"
    checksum: sha256:37b55c65465e7c1f4d1927a1a11325e7a1d2bc7ffcd38d8da50990c3a7c01e59
    summary: poc_available
    changed_fields:
      - claim_state
      - cve_verification
      - cves
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=07F76C29-1B06-5B2E-A94F-85BE7575509D&utm_source=rss&utm_medium=rss
  - revision: 4
    at: "2026-11-30T21:04:42Z"
    checksum: sha256:7f423ac517d58266369ffc0584cb2c36e90db022303ce3b3157ea46b0947ed4d
    summary: new product
    changed_fields:
      - affected_products
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=D2A2FBC7-D38C-5CC6-9D7A-9B27C36F726D&utm_source=rss&utm_medium=rss
title: 'Netpbm: Heap-based buffer overflow in sgitopnm (CVE-2026-120431)'
slug: 2026-11-netpbm-heap-overflow
description: Netpbm is vulnerable to a heap-based buffer overflow in the sgitopnm utility via crafted SGI image files, potentially allowing for arbitrary code execution.
date: "2026-11-02T15:48:38Z"
lastmod: "2026-11-30T21:04:03Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Standard vulnerability brief based on NVD data.
cpes:
  - cpe:2.3:a:netpbm:netpbm:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=07F76C29-1B06-5B2E-A94F-85BE7575509D&utm_source=rss&utm_medium=rss
  - https://sploitus.com/exploit?id=D2A2FBC7-D38C-5CC6-9D7A-9B27C36F726D&utm_source=rss&utm_medium=rss
tags:
  - vulnerability
  - remote-code-execution
  - buffer-overflow
vendors:
  - Netpbm
products:
  - Netpbm
  - Netpbm (< 10.86.51, 11.02.30, 11.15.08)
  - Netpbm (< 10.86.51, 11.x < 11.02.29, 11.03 < 11.15.07)
  - Netpbm (< 10.86.51, 11.x < 11.02.30, 11.03 < 11.15.08)
product_versions:
  - product: Netpbm
    range: < 10.86.51, < 11.02.30, < 11.15.08
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1203
    technique_name: Exploitation for Client Execution
    evidence: Attackers can supply crafted SGI files with oversized offset table lengths to write controlled data past the heap buffer, causing crashes or potential code execution.
    confidence_band: high
cve_verification:
  CVE-2026-120431:
    status: verified
    source: nvd
    checked_at: 2026-11-30T13:34:38.656701498Z
  CVE-2026-120432:
    status: verified
    source: nvd
    checked_at: 2026-11-30T13:34:42.233451545Z
  CVE-2026-120433:
    status: verified
    source: nvd
    checked_at: 2026-11-30T13:34:45.586547273Z
  CVE-2026-120434:
    status: verified
    source: nvd
    checked_at: 2026-11-30T13:34:49.318088015Z
  CVE-2026-120435:
    status: verified
    source: nvd
    checked_at: 2026-11-30T13:34:52.91030506Z
  CVE-2026-120436:
    status: verified
    source: nvd
    checked_at: 2026-11-30T13:34:56.129190223Z
cves:
  - id: CVE-2026-120431
    cvss: 7.8
    epss: 0.00212
    kev_status: "false"
  - id: CVE-2026-120432
    cvss: 7.8
    epss: 0.00167
    kev_status: "false"
  - id: CVE-2026-120433
    cvss: 7.8
    epss: 0.0018
    kev_status: "false"
  - id: CVE-2026-120434
    cvss: 7.8
    epss: 0.00212
    kev_status: "false"
  - id: CVE-2026-120435
    cvss: 7.8
    epss: 0.00212
    kev_status: "false"
  - id: CVE-2026-120436
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-120431
  - https://nvd.nist.gov/vuln/detail/CVE-2026-120432
  - https://nvd.nist.gov/vuln/detail/CVE-2026-120433
  - https://nvd.nist.gov/vuln/detail/CVE-2026-120434
  - https://nvd.nist.gov/vuln/detail/CVE-2026-120435
  - https://nvd.nist.gov/vuln/detail/CVE-2026-120436
  - https://sploitus.com/exploit?id=07F76C29-1B06-5B2E-A94F-85BE7575509D&utm_source=rss&utm_medium=rss
  - https://sploitus.com/exploit?id=D2A2FBC7-D38C-5CC6-9D7A-9B27C36F726D&utm_source=rss&utm_medium=rss
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Upgrade Netpbm to 10.86.51, 11.02.29, 11.15.07 or later
      owner: IT Operations
      due: 7d
      evidence: CVE-2026-120431 advisory remediation requirement
  hunt_leads:
    - lead: Identify processes executing sgitopnm with RLE-compressed SGI image inputs
      technique_id: T1203
      data_needed:
        - Process command line arguments for sgitopnm
        - File access logs indicating processed .sgi or .rgb files
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Vulnerability is triggered specifically by the sgitopnm utility processing crafted files
    - lead: Identify systems utilizing winicontopam on untrusted input
      technique_id: T1203
      data_needed:
        - Process execution logs
        - Application logs showing image processing events
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: winicontopam is the vulnerable component requiring input file processing.
    - lead: Search for the usage of the 'picttoppm' binary in system process logs to identify servers or applications utilizing this component.
      technique_id: T1203
      data_needed:
        - Process creation logs (e.g., Sysmon Event ID 1, Linux auditd)
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: The vulnerability exists in the scanPoly() function of the picttoppm converter.
  mitigation_plan:
    - priority: immediate
      action: Upgrade Netpbm to 10.86.51 or later
      owner: IT Operations
      addresses: CVE-2026-120431
      evidence: Vendor patch availability
    - priority: immediate
      action: Upgrade Netpbm to 10.86.51, 11.02.30, 11.15.08 or later
      owner: IT Operations
      addresses: CVE-2026-120432
      evidence: Netpbm before 10.86.51, 11.02.30, and 11.15.08 contains an integer overflow vulnerability
    - priority: immediate
      action: Upgrade Netpbm to version 10.86.51, 11.02.30, or 11.15.08 or later to patch CVE-2026-120433
      owner: IT Operations
      addresses: CVE-2026-120433
      evidence: Netpbm before 10.86.51, 11.x before 11.02.30, and 11.03 before 11.15.08 contains a stack-based buffer overflow
    - priority: immediate
      action: Upgrade Netpbm to 10.86.51, 11.02.30, or 11.15.08.
      owner: IT Operations
      addresses: CVE-2026-120434
      evidence: NVD vulnerability details regarding patched versions
updates:
  - at: "2026-11-02T15:48:49Z"
    level: L2
    summary: added coverage for Netpbm (< 10.86.51, 11.02.30, 11.15.08)
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-120433
  - at: "2026-11-02T15:48:54Z"
    level: L2
    summary: added coverage for Netpbm (< 10.86.51, 11.x < 11.02.30, 11.03 < 11.15.08)
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-120434
  - at: "2026-11-02T15:50:35Z"
    level: L2
    summary: added CVE-2026-120435
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-120435
  - at: "2026-11-30T13:34:56Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=07F76C29-1B06-5B2E-A94F-85BE7575509D&utm_source=rss&utm_medium=rss
  - at: "2026-11-30T21:04:03Z"
    level: L1
    summary: new product
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=D2A2FBC7-D38C-5CC6-9D7A-9B27C36F726D&utm_source=rss&utm_medium=rss
---

## Overview
Netpbm versions before 10.86.51, 11.x before 11.02.29, and 11.03 before 11.15.07 are affected by a heap-based buffer overflow vulnerability in the `sgitopnm` utility. The flaw exists within the `readChannels()` function and is triggered when processing RLE-compressed SGI images containing an oversized offset table. Successful exploitation can result in application crashes or arbitrary code execution.

## Impact
Successful exploitation may lead to a crash of the `sgitopnm` utility (Denial of Service) or arbitrary code execution in the context of the user executing the tool.

## Recommendation
- Inventory all systems utilizing Netpbm or libraries relying on `sgitopnm`.
- Update Netpbm to version 10.86.51, 11.02.29, 11.15.07, or later to address the vulnerability.
- Implement file integrity monitoring for high-risk input processing pipelines that utilize legacy image processing libraries.
