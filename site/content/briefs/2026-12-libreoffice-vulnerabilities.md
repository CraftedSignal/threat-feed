---
brief_id: brief-2026-12-01-libreoffice-vulnerabilities
event_id: brief-2026-12-01-libreoffice-vulnerabilities
revision: 1
activity_at: "2026-12-01T13:06:55Z"
title: 'LibreOffice: Multiple vulnerabilities'
slug: 2026-12-libreoffice-vulnerabilities
description: Multiple vulnerabilities in LibreOffice allow a local attacker to disclose information or bypass security features.
date: "2026-12-01T13:06:55Z"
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
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Information is limited to the BSI security advisory; remediation depends on vendor software updates.
vendors:
  - The Document Foundation
products:
  - LibreOffice
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4893
action_plan:
  priority: monitor_or_close
  owners:
    - IT Operations
  mitigation_plan:
    - priority: short_term
      action: Monitor The Document Foundation release notes for security patches and apply updates as they become available.
      owner: IT Operations
      addresses: LibreOffice
      evidence: Source confirms vulnerability presence necessitating update to restore security posture.
---

## Overview

The BSI has issued an advisory regarding multiple vulnerabilities in LibreOffice. A local attacker can exploit these flaws to perform unauthorized information disclosure or bypass security controls. The advisory does not disclose specific CVE identifiers or technical exploitation details at this time.

## Recommendation

- Monitor the official LibreOffice security advisories for patches and updates.
- Organizations should restrict user ability to open untrusted documents from unknown sources to mitigate potential local exploitation vectors.
- Update LibreOffice to the latest available version as soon as patches are released by The Document Foundation.
