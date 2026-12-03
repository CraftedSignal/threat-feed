---
brief_id: brief-2026-12-03-kmail-info-disclosure
event_id: brief-2026-12-03-kmail-info-disclosure
revision: 1
activity_at: "2026-12-03T14:00:07Z"
title: 'KDE Kmail: Information disclosure vulnerability'
slug: 2026-12-kmail-info-disclosure
description: A vulnerability in the Kmail email client allows a remote, anonymous attacker to perform unauthorized information disclosure.
date: "2026-12-03T14:00:07Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Content maps to BSI WID advisory.
vendors:
  - KDE
products:
  - Kmail
affected_os:
  - Linux
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4976
action_plan:
  priority: monitor_or_close
  owners:
    - IT Operations
  mitigation_plan:
    - priority: medium_term
      action: Monitor Linux distribution package managers for Kmail security updates.
      owner: IT Operations
      addresses: Kmail information disclosure vulnerability
      evidence: Source suggests waiting for distribution maintainer updates.
---

## Overview

A vulnerability exists in the Kmail email client that permits a remote, anonymous attacker to exploit the application and cause the disclosure of sensitive information. The source, BSI, indicates that users should monitor security updates provided by their Linux distribution maintainers to obtain the necessary remediation when available.

## Recommendation

- Monitor security bulletins from your Linux distribution vendor (e.g., Debian, Fedora, openSUSE) for Kmail-specific security updates.
- Apply patches as soon as they are made available by the distribution maintainers.
