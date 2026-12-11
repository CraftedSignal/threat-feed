---
brief_id: brief-2026-12-08-android-patchday
event_id: brief-2026-12-08-android-patchday
revision: 2
activity_at: "2026-12-09T03:06:52Z"
revision_history:
  - revision: 2
    at: "2026-12-09T03:06:52Z"
    checksum: sha256:6e68e322d86d3ca9320335786c3c24e3f58314b753d720842b27808cf0466be0
    summary: added coverage for Android
    changed_fields:
      - action_plan
      - content
      - lastmod
      - references
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://cyber.gc.ca/en/alerts-advisories/android-security-advisory-december-2026-monthly-rollup-av26-1240
title: 'Google Android: December 2026 security updates'
slug: 2026-12-android-patchday
description: The Canadian Centre for Cyber Security (CCCS) advises users and administrators to review and apply the December 2026 security updates for Android devices.
date: "2026-12-08T16:02:18Z"
lastmod: "2026-12-09T03:02:50Z"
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
qa_status:
  verdict: pass
tags:
  - informational
  - product-news
vendors:
  - Google
products:
  - Android
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5049
  - https://cyber.gc.ca/en/alerts-advisories/android-security-advisory-december-2026-monthly-rollup-av26-1240
  - https://source.android.com/docs/security/bulletin/2026/2026-12-01
action_plan:
  priority: elevated
  owners:
    - IT Operations
  immediate_actions:
    - action: Review the December 2026 Android Security Bulletin and apply available updates to managed Android devices
      owner: IT Operations
      due: 48h
      evidence: The Cyber Centre encourages users and administrators to review the provided web link and apply any necessary updates as they become available.
  mitigation_plan:
    - priority: immediate
      action: Deploy the December 2026 Android security update to all managed devices.
      owner: Mobile Device Management Team
      evidence: The advisory indicates the release of the December 2026 Android patchday to address security vulnerabilities.
updates:
  - at: "2026-12-09T03:02:50Z"
    level: L1
    summary: added coverage for Android
    sources:
      - cccs
    source_urls:
      - https://cyber.gc.ca/en/alerts-advisories/android-security-advisory-december-2026-monthly-rollup-av26-1240
---

## Overview

The Canadian Centre for Cyber Security (CCCS) has issued an advisory regarding the December 2026 Android security bulletin. Android has released patches to address multiple vulnerabilities affecting Android devices. The Cyber Centre advises users and administrators to review the Android Security Bulletin for December 2026 and apply updates as they become available to ensure devices are protected against reported security risks.

## Recommendation

- Review the official Android Security Bulletin for December 2026 for details on addressed vulnerabilities and impacted versions.
- Apply available security updates to all Android devices as soon as possible.
