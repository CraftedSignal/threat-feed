---
brief_id: brief-2026-11-30-opencti-info-disclosure
event_id: brief-2026-11-30-opencti-info-disclosure
revision: 1
activity_at: "2026-11-30T18:32:39Z"
title: 'OpenCTI: Information disclosure vulnerability'
slug: 2026-11-opencti-info-disclosure
description: An information disclosure vulnerability in OpenCTI can be exploited by a remote, authenticated attacker.
date: "2026-11-30T18:32:39Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Information provided is based on BSI alert; no specific patch version was provided in the source.
vendors:
  - OpenCTI
products:
  - OpenCTI
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4869
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all OpenCTI instances in the environment.
      owner: IT Operations
      due: 48h
      evidence: Inventorying the named product is a required prerequisite for applying future patches.
  enrichment_needed:
    - item: Fixed release version
      owner: CTI
      reason: The source advisory does not list a version to upgrade to.
      evidence: Source only mentions the vulnerability exists.
  hunt_leads:
    - lead: Monitor administrative logs for abnormal data export or unauthorized access attempts from authenticated users.
      data_needed:
        - OpenCTI audit logs
        - Web server access logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The vulnerability involves authenticated information disclosure, which would manifest as unexpected data access patterns.
---

## Overview

The German Federal Office for Information Security (BSI) reports an information disclosure vulnerability in OpenCTI. A remote, authenticated attacker can exploit this flaw to access sensitive information. No CVE identifier is provided in the source documentation.

## Recommendation

- Review OpenCTI security documentation and BSI advisory WID-SEC-2026-4869 for official patch release information.
- Monitor the OpenCTI vendor security notifications for updates to address this information disclosure flaw.
