---
brief_id: brief-2026-12-23-mail-make-vulnerabilities
event_id: brief-2026-12-23-mail-make-vulnerabilities
revision: 1
activity_at: "2026-12-23T06:01:06Z"
title: 'Mail::Make: Multiple vulnerabilities in Perl email builder (CVE-2026-149784, CVE-2026-149785, CVE-2026-149786)'
slug: 2026-12-mail-make-vulnerabilities
description: Mail::Make for Perl versions prior to 0.24.0 are affected by vulnerabilities allowing unauthorized information disclosure, unintended mail transmission, and Bcc list exposure.
date: "2026-12-23T06:01:06Z"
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
  validation_status: All facts derived directly from CVE Program and upstream announcement
products:
  - Mail::Make
product_versions:
  - product: Mail::Make
    range: < 0.24.0
cves:
  - id: CVE-2026-149784
    kev_status: "false"
  - id: CVE-2026-149785
    kev_status: "false"
  - id: CVE-2026-149786
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1292
  - https://cveawg.mitre.org/api/cve/CVE-2026-149784
  - https://cveawg.mitre.org/api/cve/CVE-2026-149785
  - https://cveawg.mitre.org/api/cve/CVE-2026-149786
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Application Security
  mitigation_plan:
    - priority: immediate
      action: Upgrade Mail::Make to version 0.24.0 or later in all affected Perl projects
      owner: IT Operations
      addresses: CVE-2026-149784, CVE-2026-149785, CVE-2026-149786
      evidence: Source documentation identifies version 0.24.0 as the fixed release for all three vulnerabilities.
---

## Overview

Mail::Make, a MIME email building library for Perl, contains multiple vulnerabilities in versions prior to 0.24.0. These issues allow attackers to read local files, access internal network resources, manipulate email distribution, and disclose sensitive recipient lists.

## Vulnerability Details

- CVE-2026-149784 (SSRF and Arbitrary File Read): The `html_to_inline` and `url_to_inline` methods process file:// and http:// URLs within HTML content. Attackers can leverage this to embed local files or responses from internal HTTP services into outgoing emails.
- CVE-2026-149785 (SMTP Recipient Injection): The `smtpsend` method fails to parse display names correctly. Attackers can include unintended recipient addresses within a display name, forcing the application to send mail to those addresses without the client's knowledge.
- CVE-2026-149786 (S/MIME Information Disclosure): The S/MIME signing and encryption methods serialise the entire message, including the Bcc header, before the SMTP sender removes it. This results in the Bcc list being disclosed to all recipients when using `smime_sign`, `smime_encrypt`, or `smime_sign_encrypt`.

## Recommendation

- Upgrade to Mail-Make v0.24.0 or later to remediate these vulnerabilities.
- Review applications using Mail::Make to ensure user-supplied input to `html_to_inline` and `url_to_inline` is sanitized.
- Audit existing mail workflows for potential Bcc list exposure in S/MIME implementations.
