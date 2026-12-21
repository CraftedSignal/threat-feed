---
brief_id: brief-2026-12-21-hpe-ilo-vulnerabilities
event_id: brief-2026-12-21-hpe-ilo-vulnerabilities
revision: 1
activity_at: "2026-12-21T13:14:04Z"
title: 'HPE Integrated Lights-Out: Multiple vulnerabilities'
slug: 2026-12-hpe-ilo-vulnerabilities
description: Multiple vulnerabilities in HPE Integrated Lights-Out (iLO) allow for arbitrary code execution, privilege escalation, denial of service, information disclosure, file manipulation, and security bypass.
date: "2026-12-21T13:14:04Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
qa_status:
  verdict: pass
vendors:
  - HPE
products:
  - Integrated Lights-Out
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5453
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Inventory HPE iLO interfaces and restrict network access to management subnets.
      evidence: The advisory indicates vulnerabilities in HPE Integrated Lights-Out allowing for code execution and bypass of security controls.
---

## Overview

Multiple vulnerabilities have been identified in HPE Integrated Lights-Out (iLO). These vulnerabilities could allow an attacker to execute arbitrary code, escalate privileges, perform denial-of-service (DoS) attacks, disclose sensitive information, manipulate files, and bypass security controls. Specific CVEs and affected version information are currently undisclosed in the provided advisory.

## Recommendation

* Inventory all HPE Integrated Lights-Out (iLO) management interfaces within your environment.
* Monitor the official HPE security bulletins and support pages for specific patch releases or mitigation guidance for these vulnerabilities.
* Restrict network access to iLO management interfaces to trusted internal management subnets to limit exposure to potential attackers.
