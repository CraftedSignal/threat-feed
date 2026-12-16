---
brief_id: brief-2026-12-16-mediawiki-vulnerabilities-0aca6bd7
event_id: brief-2026-12-16-mediawiki-vulnerabilities-0aca6bd7
revision: 1
activity_at: "2026-12-16T17:56:18Z"
title: 'MediaWiki: Multiple vulnerabilities'
slug: 2026-12-mediawiki-vulnerabilities-0aca6bd7
description: MediaWiki contains multiple vulnerabilities that may allow an attacker to bypass security controls, disclose sensitive information, or execute cross-site scripting (XSS) attacks.
date: "2026-12-16T17:56:18Z"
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
qa_status:
  verdict: pass
vendors:
  - MediaWiki
products:
  - MediaWiki
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5337
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Inventory all MediaWiki instances and verify the version in use against the latest release provided by the vendor.
      evidence: Source identifies multiple vulnerabilities in MediaWiki.
---

## Overview

Multiple vulnerabilities have been identified in MediaWiki. Exploitation of these flaws may allow a remote attacker to bypass existing security measures, perform unauthorized information disclosure, or execute cross-site scripting (XSS) attacks against affected installations.

## Recommendation

Review the vendor security bulletins and update MediaWiki installations to the latest available version provided by the project to address these vulnerabilities.
