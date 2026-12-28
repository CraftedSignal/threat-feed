---
brief_id: brief-2026-12-01-zyxel-gs1200v3-vulnerabilities
event_id: brief-2026-12-01-zyxel-gs1200v3-vulnerabilities
revision: 1
activity_at: "2026-12-01T23:29:16Z"
title: 'Zyxel GS1200v3 Series Switches: Multiple Vulnerabilities'
slug: 2026-12-zyxel-gs1200v3-vulnerabilities
description: Zyxel has released a security advisory concerning multiple vulnerabilities affecting several models in the GS1200v3 series of network switches.
date: "2026-12-01T23:29:16Z"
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
  validation_status: Review vendor advisory for patch availability
vendors:
  - Zyxel
products:
  - GS1200-10v3 (<= 1.00(ACPW.4)C0)
  - GS1200-5HPv3 (<= 1.00(ACPU.4)C0)
  - GS1200-5v3 (<= 1.00(ACPS.4)C0)
  - GS1200-8HPv3 (<= 1.00(ACPV.4)C0)
  - GS1200-8v3 (<= 1.00(ACPT.4)C0)
references:
  - https://cyber.gc.ca/en/alerts-advisories/zyxel-security-advisory-av26-1217
  - https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-multiple-vulnerabilities-in-gs1200v3-series-switches-12-01-2026
action_plan:
  priority: elevated
  owners:
    - IT Operations
  immediate_actions:
    - action: Inventory GS1200v3 switches and confirm current firmware versions
      owner: IT Operations
      due: 48h
      evidence: CCCS advisory recommending review of affected products
    - action: Update affected switch firmware to versions addressing these vulnerabilities
      owner: IT Operations
      due: 7d
      evidence: CCCS advisory recommending updates
---

## Overview

Zyxel has identified multiple vulnerabilities affecting various firmware versions within the GS1200v3 series switches. The impacted products and specific firmware versions are as follows:

- GS1200-10v3: 1.00(ACPW.4)C0 and earlier
- GS1200-5HPv3: 1.00(ACPU.4)C0 and earlier
- GS1200-5v3: 1.00(ACPS.4)C0 and earlier
- GS1200-8HPv3: 1.00(ACPV.4)C0 and earlier
- GS1200-8v3: 1.00(ACPT.4)C0 and earlier

Details regarding the nature of these vulnerabilities have not been explicitly disclosed in the CCCS advisory; however, Zyxel has provided a vendor-specific advisory for further investigation.

## Recommendation

- Administrators should inventory all Zyxel GS1200v3 series switches within their environment.
- Review the Zyxel security advisory (https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-multiple-vulnerabilities-in-gs1200v3-series-switches-12-01-2026) for technical details and available patches.
- Apply the recommended firmware updates as released by the vendor to address the reported vulnerabilities.
