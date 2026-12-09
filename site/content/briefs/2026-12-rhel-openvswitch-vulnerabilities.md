---
brief_id: brief-2026-12-09-rhel-openvswitch-vulnerabilities
event_id: brief-2026-12-09-rhel-openvswitch-vulnerabilities
revision: 1
activity_at: "2026-12-09T15:54:49Z"
title: 'Red Hat Enterprise Linux: OpenvSwitch vulnerabilities'
slug: 2026-12-rhel-openvswitch-vulnerabilities
description: Multiple vulnerabilities in the OpenvSwitch package in Red Hat Enterprise Linux allow a remote, anonymous attacker to cause a denial of service or other unspecified impact.
date: "2026-12-09T15:54:49Z"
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
  validation_status: No specific CVEs provided; remediations must follow vendor advisories.
vendors:
  - Red Hat
products:
  - Enterprise Linux (OpenvSwitch)
affected_os:
  - RHEL
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2023-0315
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Monitor for unexpected crashes or service interruptions in the OpenvSwitch daemon (ovs-vswitchd).
      data_needed:
        - System logs (journald/syslog)
        - Service manager logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: An remote, anonymous attacker can exploit these vulnerabilities to trigger a denial of service.
  mitigation_plan:
    - priority: immediate
      action: Inventory systems running OpenvSwitch on RHEL and await vendor patch releases.
      evidence: The source identifies multiple vulnerabilities requiring attention.
---

## Overview
Multiple vulnerabilities have been identified in the OpenvSwitch package distributed with Red Hat Enterprise Linux. An unauthenticated remote attacker can exploit these flaws to trigger a denial of service or potentially achieve other unspecified outcomes.

## Recommendation
Identify all systems running Red Hat Enterprise Linux with the OpenvSwitch package installed. Monitor official Red Hat security advisories for specific patch information and upgrade to the remediated versions as soon as they are made available.
