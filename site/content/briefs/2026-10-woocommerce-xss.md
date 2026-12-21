---
brief_id: brief-2026-10-31-woocommerce-xss
event_id: brief-2026-10-31-woocommerce-xss
revision: 3
activity_at: "2026-12-21T20:13:31Z"
revision_history:
  - revision: 2
    at: "2026-12-21T20:13:31Z"
    checksum: sha256:e56c195dad21199aeef23a696e20032cf95f970dc0dae7b1ddcf63e69f36cb4f
    summary: Updated content, lastmod, references
    changed_fields:
      - content
      - lastmod
      - references
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:b75b957d2097f3bd728975786eff23c4abdf60aa936d9b527f0b75f3c5c7154e
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'PDF Invoices & Packing Slips for WooCommerce: Stored XSS via billing address fields (CVE-2026-107750)'
slug: 2026-10-woocommerce-xss
description: The PDF Invoices & Packing Slips for WooCommerce plugin for WordPress is vulnerable to Stored Cross-Site Scripting due to insufficient input sanitization and output escaping.
date: "2026-10-31T07:51:55Z"
lastmod: "2026-12-21T20:13:03Z"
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
  - cpe:2.3:a:wordpress:pdf_invoices_packing_slips_for_woocommerce:*:*:*:*:*:*:*:*
vendors:
  - WordPress
products:
  - PDF Invoices & Packing Slips for WooCommerce (versions up to and including 5.16.4)
cves:
  - id: CVE-2026-107750
    cvss: 7.2
    kev_status: "false"
  - id: CVE-2026-92244
    cvss: 7.2
    epss: 0.003
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-107750
  - https://www.cve.org/CVERecord?id=CVE-2026-107750
  - https://www.cve.org/CVERecord?id=CVE-2026-92244
---

The PDF Invoices & Packing Slips for WooCommerce plugin for WordPress is vulnerable to Stored Cross-Site Scripting (XSS) in versions up to and including 5.16.4. The vulnerability affects the 'billing_address.first_name', 'last_name', 'company', and 'customer_note' parameters. 

The issue arises from an incomplete fix for CVE-2026-92244; while the 'wp_kses()' function blocks raw-tag payloads, it is bypassed by entity-encoded payloads that contain no literal angle-bracket characters. This allows unauthenticated attackers to inject arbitrary web scripts that execute when a user accesses an injected page.

## Recommendation

Install a current maintained plugin release containing the CVE-2026-107750 fix introduced in 5.16.5 and verify the deployed PDF Invoices & Packing Slips for WooCommerce version. The original CVE-2026-92244 affects versions through 5.16.1 and was first fixed in 5.16.2; that release is insufficient for the later incomplete-fix issue affecting versions through 5.16.4. Follow both CNA/vendor advisories rather than assuming the earlier fix covers the later flaw.
