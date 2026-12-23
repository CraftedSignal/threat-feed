---
brief_id: brief-2026-12-23-openjpeg-vulnerabilities
event_id: brief-2026-12-23-openjpeg-vulnerabilities
revision: 1
activity_at: "2026-12-23T12:15:41Z"
title: 'OpenJPEG: Multiple information disclosure and denial of service vulnerabilities'
slug: 2026-12-openjpeg-vulnerabilities
description: Multiple vulnerabilities in the OpenJPEG library allow remote, unauthenticated attackers to cause a denial of service or disclose sensitive information.
date: "2026-12-23T12:15:41Z"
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
  verdict: pass
vendors:
  - OpenJPEG
products:
  - OpenJPEG
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in OpenJPEG ausnutzen, um einen Denial of Service Zustand herbeizuführen
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5511
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify unexpected crashes or service restarts of applications utilizing the OpenJPEG library by correlating process exit codes with image processing activities.
      technique_id: T1499
      data_needed:
        - Process execution logs
        - Application crash logs
        - Service status monitoring
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in OpenJPEG ausnutzen, um einen Denial of Service Zustand herbeizuführen
  mitigation_plan:
    - priority: medium_term
      action: Inventory all applications and software libraries utilizing OpenJPEG to prepare for future patching.
---

## Overview

The BSI has released an advisory concerning multiple vulnerabilities within the OpenJPEG library. These security flaws can be exploited by a remote, unauthenticated attacker to induce a denial-of-service (DoS) condition or achieve the unauthorized disclosure of sensitive information. At the time of this report, the specific CVE identifiers and patch status remain undisclosed.

## Impact

Successful exploitation allows a remote attacker to crash the application processing the image data or expose confidential data handled by the library, impacting system availability and data confidentiality.

## Recommendation

Inventory all software dependencies and applications that incorporate the OpenJPEG library. Monitor the project's official security channels for the release of patched versions and prepare to update affected components as soon as fixes become available.
