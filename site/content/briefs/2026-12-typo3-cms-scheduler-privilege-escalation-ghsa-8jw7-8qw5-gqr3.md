---
brief_id: brief-2026-12-02-typo3-cms-scheduler-privilege-escalation-ghsa-8jw7-8qw5-gqr3
event_id: brief-2026-12-02-typo3-cms-scheduler-privilege-escalation-ghsa-8jw7-8qw5-gqr3
revision: 1
activity_at: "2026-12-02T21:51:20Z"
title: TYPO3 CMS Privilege Escalation via Scheduler
slug: 2026-12-typo3-cms-scheduler-privilege-escalation-ghsa-8jw7-8qw5-gqr3
description: A vulnerability in the TYPO3 CMS lowlevel package allows backend administrators lacking system maintainer privileges to execute unauthorized configuration commands through the Scheduler.
date: "2026-12-02T21:51:20Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:typo3:typo3_cms:*:*:*:*:*:*:*:*
vendors:
  - TYPO3
products:
  - TYPO3 CMS
product_versions:
  - product: TYPO3 CMS
    range: '>= 14.2.0, < 14.3.7'
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: As a consequence, this allowed them, for example, to gain system maintainer privileges or cause a denial of service.
cves:
  - id: CVE-2026-85400
    epss: 0.00288
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-8jw7-8qw5-gqr3
  - https://cveawg.mitre.org/api/cve/CVE-2026-85400
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify backend administrator accounts that have created or modified scheduled tasks involving the 'configuration:remove', 'configuration:set', or 'configuration:show' commands.
      technique_id: T1068
      data_needed:
        - TYPO3 scheduler task logs
        - TYPO3 audit logs for task management
        - Backend user activity logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Backend administrators without system maintainer privileges were able to schedule any of the configuration:remove, configuration:set, and configuration:show commands... As a consequence, this allowed them, for example, to gain system maintainer privileges.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to TYPO3 CMS version 14.3.7 LTS or later
      addresses: CVE-2026-85400
      evidence: Update to TYPO3 version 14.3.7 LTS that fixes the problem described.
---

## Overview

A vulnerability (CVE-2026-85400) in the TYPO3 CMS lowlevel package allows backend administrators without system maintainer privileges to schedule the execution of configuration:read, configuration:set, and configuration:show commands. 

## Attack Chain

Exploitation requires an authenticated administrator-level backend user account. By leveraging the Scheduler, an attacker can invoke commands normally restricted to system maintainers to modify arbitrary system configurations.

## Impact

Successful exploitation may allow an attacker to gain system maintainer privileges or cause a denial of service.

## Recommendation

- Upgrade to TYPO3 CMS version 14.3.7 LTS or later.
- Existing Scheduler tasks configured to execute the mentioned configuration:* commands will no longer function; implement alternative execution methods such as custom cronjobs for necessary configuration tasks.
