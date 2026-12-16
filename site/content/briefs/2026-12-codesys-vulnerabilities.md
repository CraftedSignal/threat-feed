---
brief_id: brief-2026-12-16-codesys-vulnerabilities
event_id: brief-2026-12-16-codesys-vulnerabilities
revision: 1
activity_at: "2026-12-16T17:56:26Z"
title: 'CODESYS Control: Remote vulnerabilities'
slug: 2026-12-codesys-vulnerabilities
description: Multiple vulnerabilities in CODESYS Control allow a remote, unauthenticated attacker to execute arbitrary code, cause a denial-of-service condition, or perform information disclosure.
date: "2026-12-16T17:56:26Z"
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
qa_status:
  verdict: pass
vendors:
  - CODESYS
products:
  - CODESYS Control
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4899
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Inventory all CODESYS Control instances across the environment.
      owner: Asset Management Team
      evidence: Source identifies CODESYS Control as the affected product.
    - priority: short_term
      action: Restrict network access to CODESYS Control interfaces.
      owner: Network Engineering
      evidence: The advisory notes the attack vector is remote and anonymous.
---

## Overview

Multiple vulnerabilities have been identified in CODESYS Control. A remote, unauthenticated attacker can exploit these flaws to achieve arbitrary code execution, trigger a denial-of-service state, or perform unauthorized information disclosure.

## Recommendation

- Monitor the BSI or CODESYS security portals for specific version information and patch availability.
- Inventory all instances of CODESYS Control to prepare for patching once the manufacturer provides fixed versions.
- Restrict network access to CODESYS Control interfaces to trusted segments to mitigate remote exploitation risks.
