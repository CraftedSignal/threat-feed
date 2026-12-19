---
brief_id: brief-2026-12-16-ad-privileged-access
event_id: brief-2026-12-16-ad-privileged-access
revision: 1
activity_at: "2026-12-16T00:45:52Z"
title: 'Active Directory: Detection of privileged group membership enumeration'
slug: 2026-12-ad-privileged-access
description: This analytic identifies reads of the member or memberOf attributes on privileged Active Directory groups using Windows Security Event 4662.
date: "2026-12-16T00:45:52Z"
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
  likelihood: likely
tags:
  - active-directory
  - discovery
vendors:
  - Microsoft
products:
  - Active Directory
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1087.002
    technique_name: Domain Account
    evidence: This analytic detects reads of the member or memberOf attributes on privileged Active Directory groups, such as Domain Admins or Enterprise Admins.
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_ad_privileged_object_access_activity.yml
  - https://medium.com/securonix-tech-blog/detecting-ldap-enumeration-and-bloodhound-s-sharphound-collector-using-active-directory-decoys-dfc840f2f644
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4662
  - https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/763d0861-f4f6-4251-847e-7e8dedcfe73f
  - https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/cc24555b-61c7-49a2-9748-167b8ce5a512
  - https://attack.mitre.org/tactics/TA0007/
action_plan:
  hunt_leads:
    - lead: Identify accounts performing LDAP read operations (AccessMask bit 16) against privileged Active Directory groups (e.g., Domain Admins, Enterprise Admins) by filtering for specifically sensitive 'member' and 'memberOf' property GUIDs in Event 4662 logs.
      technique_id: T1087.002
      data_needed:
        - Windows Event Log Security 4662
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: This analytic detects reads of the member or memberOf attributes on privileged Active Directory groups, such as Domain Admins or Enterprise Admins.
---

## Overview
This analytic detects reads of the member or memberOf attributes on privileged Active Directory groups, such as Domain Admins or Enterprise Admins, using Windows Security Event 4662. The search identifies the account that queried the group membership and the specific groups targeted.

## Attack Chain
This analytic falls under the Discovery tactic (TA0007), specifically focusing on Domain Account discovery techniques (T1087.002).

## Impact
Querying privileged group membership attributes is a common technique used to map privilege paths for escalation or lateral movement. However, administrators, service accounts, and management tools may perform these queries legitimately.

## Recommendation
- Enable 'Audit Directory Service Access' and configure success audit entries for 'Read Property' on 'member' and 'memberOf' attributes for target groups.
- Collect event 4662, allowing it through the Windows add-on input filters.
- Resolve Active Directory object GUIDs to distinguished names at collection time (e.g., by configuring `evt_resolve_ad_obj=1` on the Security input where supported).
- Review identified activity against known administrative baselines to minimize false positives.
