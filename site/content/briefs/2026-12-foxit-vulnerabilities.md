---
brief_id: brief-2026-12-01-foxit-vulnerabilities
event_id: brief-2026-12-01-foxit-vulnerabilities
revision: 1
activity_at: "2026-12-01T13:06:10Z"
title: 'Foxit PDF Reader and Foxit PDF Editor: Multiple vulnerabilities'
slug: 2026-12-foxit-vulnerabilities
description: Multiple vulnerabilities in Foxit PDF Reader and Foxit PDF Editor allow a local attacker to perform information disclosure, file manipulation, or cause a denial-of-service condition.
date: "2026-12-01T13:06:10Z"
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
  validation_status: Need to await further vendor details to confirm specific product versions and CVE identifiers.
vendors:
  - Foxit
products:
  - Foxit PDF Editor
  - Foxit PDF Reader
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4904
action_plan:
  priority: monitor_or_close
  owners:
    - IT Operations
  immediate_actions:
    - action: Subscribe to Foxit security notifications to receive alerts regarding patch availability for these vulnerabilities
      owner: IT Operations
  mitigation_plan:
    - priority: short_term
      action: Apply software updates for Foxit PDF Reader and Foxit PDF Editor once the vendor releases fixed versions
      owner: IT Operations
      addresses: Multiple local vulnerabilities
      evidence: Source confirms vulnerabilities exist and requires remediation
---

## Overview

The BSI has reported multiple vulnerabilities in Foxit PDF Reader and Foxit PDF Editor. A local attacker can exploit these flaws to achieve information disclosure, unauthorized file manipulation, or cause a denial-of-service state. The specific technical details, CVE identifiers, and fixed version information remain undisclosed in the primary advisory.

## Recommendation

- Monitor the vendor website for security updates and patches addressing these vulnerabilities.
- Enforce the principle of least privilege for local users to limit the potential impact of local exploitation attempts on PDF processing software.
- Ensure all installations of Foxit PDF Reader and Foxit PDF Editor are updated to the latest available version as soon as the vendor releases patches.
