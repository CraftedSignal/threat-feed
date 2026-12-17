---
brief_id: brief-2026-12-17-litellm-vulns
event_id: brief-2026-12-17-litellm-vulns
revision: 1
activity_at: "2026-12-17T15:38:43Z"
title: 'LiteLLM: Multiple vulnerabilities'
slug: 2026-12-litellm-vulns
description: LiteLLM contains multiple vulnerabilities that may allow an attacker to disclose sensitive information, escalate privileges, manipulate data, and bypass security controls.
date: "2026-12-17T15:38:43Z"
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
  verdict: pass_with_fixes
vendors:
  - LiteLLM
products:
  - LiteLLM
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5362
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Inventory all deployments of LiteLLM to assess exposure and ensure monitoring is active.
      evidence: Source identifies multiple vulnerabilities that require organizational awareness.
  gaps:
    - Lack of specific CVE IDs or affected version ranges hinders targeted patching.
---

## Overview

According to BSI (CERT-Bund), multiple vulnerabilities have been identified in LiteLLM. Successful exploitation can result in sensitive information disclosure, unauthorized privilege escalation, data manipulation, and the bypass of existing security controls. At the time of this report, specific CVE identifiers, affected versions, and remediation details were not provided in the advisory.

## Recommendation

- Inventory all instances of LiteLLM in your environment.
- Review vendor announcements for security updates and patch availability regarding these vulnerabilities.
- Monitor logs for unauthorized configuration changes or access patterns consistent with the described impacts, such as privilege escalation or data manipulation attempts.
