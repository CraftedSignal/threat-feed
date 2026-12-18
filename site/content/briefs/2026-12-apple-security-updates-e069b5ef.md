---
brief_id: brief-2026-12-16-apple-security-updates-e069b5ef
event_id: brief-2026-12-16-apple-security-updates-e069b5ef
revision: 2
activity_at: "2026-12-18T13:48:47Z"
revision_history:
  - revision: 2
    at: "2026-12-18T13:48:47Z"
    checksum: sha256:c8ac40c33083eb22d33fe42af6161ca2ea66f9f2cf5d08b20246202f3827f7dd
    summary: added CVE-2026-86919
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-86919
title: Apple Security Advisories (December 2026)
slug: 2026-12-apple-security-updates-e069b5ef
description: Apple has released security updates addressing vulnerabilities across multiple products, including iOS, iPadOS, various versions of macOS, Safari, tvOS, visionOS, watchOS, and XcodeOS.
date: "2026-12-16T04:56:12Z"
lastmod: "2026-12-18T13:38:51Z"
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
  validation_status: Content reviewed against the provided Canadian Centre for Cyber Security advisory.
cpes:
  - cpe:2.3:o:apple:ipados:*:*:*:*:*:*:*:*
  - cpe:2.3:o:apple:iphone_os:*:*:*:*:*:*:*:*
  - cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*
  - cpe:2.3:o:apple:visionos:*:*:*:*:*:*:*:*
vendors:
  - Apple
products:
  - iOS
  - iPadOS
  - MacOS Golden Gate
  - MacOS Sequoia
  - MacOS Tahoe
  - Safari
  - tvOS
  - visionOS
  - watchOS
  - XcodeOS
product_versions:
  - product: iOS
    range: < 26.7.4, < 27.3
  - product: iPadOS
    range: < 26.7.4, < 27.3
  - product: MacOS Golden Gate
    range: < 27.3
  - product: MacOS Sequoia
    range: < 15.8.4
  - product: MacOS Tahoe
    range: < 26.7.4
  - product: Safari
    range: < 27.3
  - product: tvOS
    range: < 27.3
  - product: visionOS
    range: < 27.3
  - product: watchOS
    range: < 27.3
  - product: XcodeOS
    range: < 27.3
cve_verification:
  CVE-2026-86919:
    status: verified
    source: nvd
    checked_at: 2026-12-18T13:38:51.349869182Z
cves:
  - id: CVE-2026-86919
    cvss: 8.8
    epss: 0.00392
    kev_status: "false"
references:
  - https://cyber.gc.ca/en/alerts-advisories/apple-security-advisory-av26-1266
  - https://support.apple.com/en-us/100100
  - https://nvd.nist.gov/vuln/detail/CVE-2026-86919
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Asset Management
  mitigation_plan:
    - priority: immediate
      action: Update Apple devices to the latest patched versions as specified in the advisory.
      owner: IT Operations
      addresses: All affected Apple software products listed in the advisory.
      evidence: The Cyber Centre encourages users and administrators to review the provided web link and apply any necessary updates as they become available.
updates:
  - at: "2026-12-18T13:38:51Z"
    level: L2
    summary: added CVE-2026-86919
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-86919
---

## Overview
Apple has released security updates to address undisclosed vulnerabilities affecting a wide range of platforms. The update release addresses security gaps in iOS, iPadOS, macOS (Golden Gate, Tahoe, and Sequoia), Safari, tvOS, visionOS, watchOS, and XcodeOS. The specific technical nature of these vulnerabilities remains undisclosed in the current advisory.

## Recommendation
- Inventory all Apple devices and development environments within the organization.
- Update iOS and iPadOS to version 26.7.4 or 27.3 or later as applicable.
- Update macOS Golden Gate and Safari to version 27.3 or later.
- Update macOS Tahoe to version 26.7.4 or later.
- Update macOS Sequoia to version 15.8.4 or later.
- Update tvOS, visionOS, watchOS, and XcodeOS to version 27.3 or later.
- Monitor the official Apple Security Releases portal for further technical details as they become available.
