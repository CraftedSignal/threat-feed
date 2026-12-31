---
brief_id: brief-2026-12-31-vvveb-incomplete-fix
event_id: brief-2026-12-31-vvveb-incomplete-fix
revision: 1
activity_at: "2026-12-31T18:13:16Z"
title: 'Vvveb: Incomplete patch for CVE-2026-41934 allows file extension bypass'
slug: 2026-12-vvveb-incomplete-fix
description: Vvveb versions up to and including 1.0.8.6 contain an incomplete fix for a file upload restriction vulnerability.
date: "2026-12-31T18:13:16Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: D
  credibility: "3"
  rating: D3
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:givanz:vvveb:*:*:*:*:*:*:*:*
tags:
  - vulnerability
  - web
vendors:
  - givanz
products:
  - Vvveb
product_versions:
  - product: Vvveb
    range: < 1.0.8.2
cves:
  - id: CVE-2026-126372
    cvss: 8.8
    epss: 0.00449
    kev_status: "false"
  - id: CVE-2026-41934
    cvss: 8.8
    epss: 0.00725
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1406
  - https://github.com/givanz/Vvveb/security/advisories/GHSA-7h6v-ww3f-24pp
  - https://github.com/givanz/Vvveb/commit/b89c5ea323df
  - https://cveawg.mitre.org/api/cve/CVE-2026-126372
  - https://cveawg.mitre.org/api/cve/CVE-2026-41934
---

## Overview
Vvveb versions up to and including 1.0.8.6 contain an incomplete fix for CVE-2026-41934. The original patch, which aimed to restrict file extensions for non-administrator roles in the `Vvveb\Controller\Editor\Code::save()` method, failed to properly update the `MediaTrait::$uploadDenyExtensions` list to include the `.tpl` extension.

## Attack Chain
Authenticated users with editor or site_admin roles can leverage this omission to upload or rename files to `.tpl` within theme and plugin directories via the `module=editor/code` endpoint using `action=upload` or `action=rename`. This bypasses security checks that were intended to mitigate unauthorized file uploads.

## Impact
This vulnerability permits the placement of server-side templates, bypassing established file extension restrictions. The impact depends on the server-side processing of these template files.

## Recommendation
Upgrade to Vvveb 1.0.9.0 or later, which includes commit `b89c5ea323df` that adds `tpl` to the denied extensions list.
