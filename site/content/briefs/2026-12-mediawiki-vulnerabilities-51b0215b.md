---
brief_id: brief-2026-12-22-mediawiki-vulnerabilities-51b0215b
event_id: brief-2026-12-22-mediawiki-vulnerabilities-51b0215b
revision: 1
activity_at: "2026-12-22T17:11:01Z"
title: MediaWiki multiple security vulnerabilities
slug: 2026-12-mediawiki-vulnerabilities-51b0215b
description: MediaWiki is affected by multiple vulnerabilities allowing for data manipulation, denial-of-service, information disclosure, SQL injection, cross-site scripting, security bypass, and arbitrary code execution.
date: "2026-12-22T17:11:01Z"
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
vendors:
  - Wikimedia
products:
  - MediaWiki
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5359
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Inventory all MediaWiki installations and verify current version against vendor security updates.
      owner: Asset Management Team
      evidence: Source advises multiple vulnerabilities in MediaWiki requiring mitigation.
---

## Overview

The BSI has issued an advisory regarding multiple vulnerabilities in MediaWiki. These flaws may be exploited by an attacker to manipulate data, perform denial-of-service (DoS) attacks, disclose information, conduct SQL injection or Cross-Site Scripting (XSS) attacks, bypass security controls, and execute arbitrary code.

## Recommendation

- Identify all instances of MediaWiki within the environment.
- Review the official BSI advisory and the vendor's security release notes for specific affected versions and available patches.
- Prioritize the application of security updates provided by the vendor to address these vulnerabilities.
