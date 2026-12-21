---
brief_id: brief-2026-10-29-basercms-path-traversal
event_id: brief-2026-10-29-basercms-path-traversal
revision: 3
activity_at: "2026-12-21T19:53:55Z"
revision_history:
  - revision: 2
    at: "2026-12-21T19:53:55Z"
    checksum: sha256:dda8b699bd113de9671e69dd374cb07c90245f87c8b56c9f8442bd0c4e4c095d
    summary: Updated affected_products, content, lastmod, references
    changed_fields:
      - affected_products
      - content
      - lastmod
      - references
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:74d2a83e44189368d994ac3580bd3804114de8805dc81575ac8a7fa40024b071
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'baserCMS: BcThemeFile plugin arbitrary file write (CVE-2026-114622)'
slug: 2026-10-basercms-path-traversal
description: A path traversal vulnerability exists in the BcThemeFile plugin for baserCMS where percent-encoded traversal sequences bypass validation, allowing an authenticated administrator to write PHP files outside the intended theme directory.
date: "2026-10-29T19:57:53Z"
lastmod: "2026-12-21T19:53:27Z"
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
cpes:
  - cpe:2.3:a:basercms:basercms:*:*:*:*:*:*:*:*
vendors:
  - baserCMS
products:
  - BcThemeFile plugin
  - BcThemeFile plugin (5.2.3 before 5.3.2, 5.4.0 before 5.4.2)
product_versions:
  - product: BcThemeFile plugin
    range: < 5.2.3
cves:
  - id: CVE-2026-114622
    epss: 0.00488
    kev_status: "false"
  - id: CVE-2026-30940
    epss: 0.01193
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-114622
  - https://www.cve.org/CVERecord?id=CVE-2026-114622
  - https://github.com/baserproject/basercms/security/advisories/GHSA-q7g3-qwrc-mp89
  - https://www.cve.org/CVERecord?id=CVE-2026-30940
  - https://github.com/baserproject/basercms/security/advisories/GHSA-c5c6-37vq-pjcq
---

CVE-2026-114622 affects the optional BcThemeFile plugin in baserCMS versions 5.2.3 before 5.3.2 and 5.4.0 before 5.4.2. The Admin API performs validation before applying `rawurldecode()` to path inputs. Because `normalizePath()` only resolves literal dot segments, percent-encoded traversal sequences can bypass containment checks. An authenticated administrator can exploit this to write PHP files into writable locations, such as the webroot, exceeding the intended theme-template editing boundary. This issue is a bypass of protections associated with CVE-2026-30940.

## Recommendation

Apply the branch-appropriate baserCMS fix: CVE-2026-114622 affects 5.2.3 up to but excluding 5.3.2, and 5.4.0 up to but excluding 5.4.2; use a fixed release on the applicable branch. CVE-2026-30940 is the earlier issue affecting versions before 5.2.3. Upgrading only to 5.2.3 does not resolve the later bypass. Verify the running BcThemeFile/baserCMS release against both vendor advisories after deployment.
