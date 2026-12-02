---
brief_id: brief-2026-12-02-mediawiki-vulnerabilities
event_id: brief-2026-12-02-mediawiki-vulnerabilities
revision: 1
activity_at: "2026-12-02T11:21:11Z"
title: 'MediaWiki and Extensions: Multiple Vulnerabilities'
slug: 2026-12-mediawiki-vulnerabilities
description: Multiple vulnerabilities in MediaWiki and its extensions enable attackers to bypass security controls, escalate privileges, perform account takeover, conduct cross-site scripting, execute open redirects, manipulate or disclose data, and trigger denial-of-service.
date: "2026-12-02T11:21:11Z"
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
  likelihood: very likely
qa_status:
  verdict: pass_with_fixes
  validation_status: Awaiting specific CVE details from the vendor to map to local infrastructure versions.
tags:
  - webserver
  - vulnerability
vendors:
  - MediaWiki
products:
  - MediaWiki
  - MediaWiki Extensions
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4788
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all MediaWiki instances and extensions across the organization.
      owner: IT Operations
      due: 48h
      evidence: Source identifies multiple vulnerabilities in MediaWiki and extensions.
  hunt_leads:
    - lead: Monitor web server logs for suspicious URL parameters indicative of XSS injection, path traversal, or unexpected administrative actions.
      data_needed:
        - Web server access logs
        - Application error logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Source notes vulnerabilities allowing security bypass, XSS, and data manipulation.
---

## Overview

The BSI has identified multiple vulnerabilities within MediaWiki and its extensions. These flaws allow attackers to perform various malicious actions, including the bypass of security measures, takeover of user and administrator accounts, privilege escalation, cross-site scripting (XSS), open redirection to malicious websites, unauthorized data disclosure or manipulation, and the initiation of denial-of-service (DoS) conditions.

## Recommendation

- Immediately audit your MediaWiki installation to identify installed versions and active extensions.
- Monitor the official MediaWiki release channel for specific security updates that address these vulnerabilities.
- Review access logs and error logs for suspicious activities, specifically focusing on unexpected administrative account behavior or malformed web requests targeting parameters known to trigger XSS or DoS.
- Ensure that all MediaWiki extensions are updated to their latest versions concurrently with the core software.
