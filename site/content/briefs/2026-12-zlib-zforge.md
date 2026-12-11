---
brief_id: brief-2026-12-11-zlib-zforge
event_id: brief-2026-12-11-zlib-zforge
revision: 1
activity_at: "2026-12-11T00:44:48Z"
title: 'ZForge: Agent-driven discovery of uninitialized memory disclosure in apple-zlib (CVE-2026-28920)'
slug: 2026-12-zlib-zforge
description: Project Zero researchers developed ZForge, an agent-driven fuzzer for binary parsers, and used it to identify CVE-2026-28920, an uninitialized memory disclosure vulnerability in apple-zlib affecting multiple Apple platforms.
date: "2026-12-11T00:44:48Z"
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
  verdict: pass
tags:
  - vulnerability
  - fuzzing
  - research
vendors:
  - Apple
products:
  - iOS and iPadOS (before 18.7.9, before 26.5)
  - macOS (before 14.8.7, before 15.7.7, before 26.5)
  - tvOS
  - visionOS
  - watchOS
product_versions:
  - product: tvOS
    range: before 26.5
  - product: visionOS
    range: before 26.5
  - product: watchOS
    range: before 26.5
cves:
  - id: CVE-2005-1849
    kev_status: "false"
  - id: CVE-2026-28920
    kev_status: "false"
references:
  - https://projectzero.google/2026/12/ubiquitous-binary-zlib.html
  - https://cveawg.mitre.org/api/cve/CVE-2005-1849
  - https://cveawg.mitre.org/api/cve/CVE-2026-28920
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Patch Apple platforms to identified fixed versions for CVE-2026-28920.
      owner: IT Operations
      due: 48h
      evidence: Fixed release versions provided for iOS, macOS, tvOS, visionOS, and watchOS.
  mitigation_plan:
    - priority: immediate
      action: Upgrade iOS and iPadOS to 18.7.9 or 26.5; macOS to 14.8.7, 15.7.7, or 26.5; tvOS/visionOS/watchOS to 26.5.
      owner: IT Operations
      addresses: CVE-2026-28920
      evidence: Source CVE advisory
---

## Overview
Project Zero has introduced ZForge, an agent-driven toolset designed to improve the testability of complex low-level binary parsers like compression libraries. The toolset uses a synthesizer to create syntactically valid but semantically invalid bitstreams and an intermediate language (IL) fuzzer to explore deep code paths. Researchers successfully applied ZForge to the zlib compression library, uncovering CVE-2026-28920, an uninitialized memory disclosure vulnerability within apple-zlib that is reachable through maliciously crafted websites.

## Impact
CVE-2026-28920 allows remote attackers to trigger an information disclosure by enticing a user to visit a maliciously crafted website. This issue impacts various Apple products, including those employing Memory Integrity Enforcement (MIE).

## Recommendation
- Prioritize patching all affected Apple devices immediately to the documented versions or later.
- Apple and macOS users should apply the following security updates:
 - Upgrade iOS and iPadOS to 18.7.9 or 26.5.
 - Upgrade macOS to 14.8.7 (Sonoma), 15.7.7 (Sequoia), or 26.5 (Tahoe).
 - Upgrade tvOS, visionOS, and watchOS to 26.5.
