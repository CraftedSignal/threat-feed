---
brief_id: brief-2026-12-24-grub2-vulnerabilities
event_id: brief-2026-12-24-grub2-vulnerabilities
revision: 1
activity_at: "2026-12-24T10:23:26Z"
title: 'GNU Grub2: Multiple vulnerabilities'
slug: 2026-12-grub2-vulnerabilities
description: Local attackers can exploit multiple vulnerabilities in the Grub2 bootloader to bypass security controls, manipulate files, or trigger a denial of service condition.
date: "2026-12-24T10:23:26Z"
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
vendors:
  - GNU
products:
  - Grub2
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2022-2058
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: medium_term
      action: Monitor vendor package repositories and apply updates for Grub2
      addresses: Grub2 vulnerabilities
      evidence: Ein lokaler Angreifer kann mehrere Schwachstellen in Grub ausnutzen
---

## Overview
Multiple vulnerabilities in the GNU Grub2 bootloader allow a local attacker to bypass security mechanisms, manipulate files, or cause a denial of service on affected systems. These vulnerabilities require local access to the target system to impact the boot process.

## Impact
Successful exploitation may allow for the bypass of boot-time security controls, unauthorized file manipulation, or a system denial of service. The vulnerabilities are exploitable by local attackers.

## Recommendation
Administrators should monitor vendor security advisories for updates to the Grub2 package and apply patches as they become available for their specific Linux distribution. Given that these vulnerabilities require local access, maintain physical security and restrict local account access to systems using Grub2.
