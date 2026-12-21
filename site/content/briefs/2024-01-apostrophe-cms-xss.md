---
brief_id: brief-2024-01-09-apostrophe-cms-xss
event_id: brief-2024-01-09-apostrophe-cms-xss
revision: 3
activity_at: "2026-12-21T14:01:10Z"
revision_history:
  - revision: 2
    at: "2026-12-21T14:01:10Z"
    checksum: sha256:2f389ea632c175ba6a0f045a6238580130f78e8aa143d52c913da9567a2bcc8a
    summary: 'Source chronology and scope corrected: the CVE record was published on 2026-04-15 and the cited GHSA on 2026-04-16. The inherited 2024 date is retained for immutable feed history and is not either source''s publication date. Impact wording is limited to the advisory''s authenticated-browser API/data-exposure scope. Unsupported takeover/escalation claims, mismatched or ungrounded ATT&CK attribution, unvalidated CVE-specific rules, and demonstration/reference entries misclassified as indicators were withdrawn. Browser JavaScript execution remains a supported source fact; no in-the-wild exploitation is asserted.'
    changed_fields:
      - affected_products
      - affected_vendors
      - content
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - rules
      - ttps
      - updates
    source_urls:
      - https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/35xxx/CVE-2026-35569.json
      - https://github.com/apostrophecms/apostrophe/security/advisories/GHSA-855c-r2vq-c292
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:455327ebf05e4ee9f1e7bb6bac0c36f48a084010641106fd9bc89d89f1936947
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: ApostropheCMS Stored XSS Vulnerability in SEO Fields (CVE-2026-35569)
slug: 2024-01-apostrophe-cms-xss
description: A stored XSS vulnerability in ApostropheCMS versions 4.28.0 and prior allows attackers to inject arbitrary JavaScript into SEO-related fields, leading to potential data exfiltration and unauthorized actions.
date: "2024-01-09T18:00:00Z"
lastmod: "2026-12-21T14:00:41Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
tags:
  - xss
  - apostrophecms
  - cve-2026-35569
  - web-application
vendors:
  - apostrophecms
products:
  - apostrophe
cves:
  - id: CVE-2026-35569
    cvss: 8.7
    epss: 0.00355
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-35569
updates:
  - at: "2026-12-21T13:37:02Z"
    level: L1
    summary: 'Source chronology and scope corrected: the CVE record was published on 2026-04-15 and the cited GHSA on 2026-04-16. The inherited 2024 date is retained for immutable feed history and is not either source''s publication date. Impact wording is limited to the advisory''s authenticated-browser API/data-exposure scope. Unsupported takeover/escalation claims, mismatched or ungrounded ATT&CK attribution, unvalidated CVE-specific rules, and demonstration/reference entries misclassified as indicators were withdrawn. Browser JavaScript execution remains a supported source fact; no in-the-wild exploitation is asserted.'
    sources:
      - editorial-review
    source_urls:
      - https://github.com/apostrophecms/apostrophe/security/advisories/GHSA-855c-r2vq-c292
      - https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/35xxx/CVE-2026-35569.json
---

## Overview

ApostropheCMS, a Node.js content management system, is vulnerable to a stored cross-site scripting (XSS) attack. This vulnerability, identified as CVE-2026-35569, affects versions 4.28.0 and earlier. The flaw resides in SEO-related fields, specifically the SEO Title and Meta Description, where user-controlled input is rendered without proper output encoding. An attacker can inject malicious JavaScript code that executes in the browser of any authenticated user viewing the affected page. The vulnerability has been patched in version 4.29.0. The advisory documents authenticated API requests and exposure of application data through an affected user's browser session; it does not establish a separate privilege-escalation vulnerability or server takeover.

## Attack Chain

This section summarizes the advisory's authenticated-browser demonstration scenario. It does not assert in-the-wild exploitation or initial compromise; any demonstration endpoint is not an indicator of compromise.

1.  An attacker authenticates to the ApostropheCMS instance with sufficient privileges to modify SEO-related fields.
2.  The attacker crafts a malicious payload, such as ">&lt;/title>&lt;script>alert(1)&lt;/script>", designed to break out of the intended HTML context.
3.  The attacker injects the malicious payload into the SEO Title or Meta Description field of a page or content item.
4.  The attacker saves the changes to the page or content item, storing the XSS payload in the database.
5.  An authenticated user views the page or content item with the injected XSS payload.
6.  The malicious JavaScript code executes within the user's browser, allowing the attacker to perform actions on behalf of the user.
7.  The attacker can leverage the XSS to make authenticated API requests to access sensitive data like usernames, email addresses, and roles.
8.  The attacker exfiltrates the stolen data to an attacker-controlled server for further malicious use.

## Impact

The advisory documents stored XSS in the browser context of an authenticated user, allowing session-riding API requests and exposure of sensitive application data. This does not establish a separate privilege-escalation vulnerability or server takeover. The advisory lists ApostropheCMS 4.28.0 and earlier as affected and 4.29.0 as fixed.

## Recommendation

*   Upgrade ApostropheCMS to version 4.29.0 or later to patch the vulnerability (CVE-2026-35569).
*   Implement input validation and output encoding on all user-supplied data, especially in SEO-related fields, to prevent XSS attacks.
*   Review and audit existing content for potentially malicious code injected into SEO Title and Meta Description fields.
