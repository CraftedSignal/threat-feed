---
brief_id: brief-2026-12-02-typo3-cms-scheduler-privilege-escalation-ghsa-8jw7-8qw5-gqr3
event_id: brief-2026-12-02-typo3-cms-scheduler-privilege-escalation-ghsa-8jw7-8qw5-gqr3
revision: 2
activity_at: "2026-12-03T01:27:30Z"
revision_history:
  - revision: 2
    at: "2026-12-03T01:27:30Z"
    checksum: sha256:5b51196503d40177841af2934309a431e5164dd321264bf7526cdd993ee5f472
    summary: poc_available
    changed_fields:
      - cve_verification
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=D3F5CE5A-4A2E-543C-9447-B432CB8E8B7A&utm_source=rss&utm_medium=rss
title: TYPO3 CMS Privilege Escalation via Scheduler
slug: 2026-12-typo3-cms-scheduler-privilege-escalation-ghsa-8jw7-8qw5-gqr3
description: A vulnerability in the TYPO3 CMS lowlevel package allows backend administrators lacking system maintainer privileges to execute unauthorized configuration commands through the Scheduler.
date: "2026-12-02T21:51:20Z"
lastmod: "2026-12-03T01:25:28Z"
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
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=D3F5CE5A-4A2E-543C-9447-B432CB8E8B7A&utm_source=rss&utm_medium=rss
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
cve_verification:
  CVE-2026-85400:
    status: verified
    source: nvd
    checked_at: 2026-12-03T01:25:28.321401907Z
cves:
  - id: CVE-2026-85400
    epss: 0.00288
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-8jw7-8qw5-gqr3
  - https://cveawg.mitre.org/api/cve/CVE-2026-85400
  - https://sploitus.com/exploit?id=D3F5CE5A-4A2E-543C-9447-B432CB8E8B7A&utm_source=rss&utm_medium=rss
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
updates:
  - at: "2026-12-03T01:25:28Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=D3F5CE5A-4A2E-543C-9447-B432CB8E8B7A&utm_source=rss&utm_medium=rss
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
