---
brief_id: brief-2026-12-16-short-lived-spn
event_id: brief-2026-12-16-short-lived-spn
revision: 1
activity_at: "2026-12-16T00:45:56Z"
title: 'Active Directory: Short-lived ServicePrincipalName (SPN) account modifications'
slug: 2026-12-short-lived-spn
description: This analytic uses Windows Security event 5136 to identify when a Service Principal Name is added to and removed from a domain account within five minutes, which may indicate an attempt to perform Kerberoasting.
date: "2026-12-16T00:45:56Z"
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
tags:
  - kerberoasting
  - active-directory
  - persistence
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1098
    technique_name: Account Manipulation
    evidence: A short-lived SPN may indicate an attempt to perform Kerberoasting.
references:
  - https://adsecurity.org/?p=3466
  - https://www.thehacker.recipes/ad/movement/dacl/targeted-kerberoasting
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5136
  - https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/t1208-kerberoasting
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_ad_short_lived_domain_account_serviceprincipalname.yml
rules:
  - title: Windows AD Short Lived Domain Account ServicePrincipalName
    description: Detects the addition and removal of a ServicePrincipalName attribute within a five-minute window using Windows Event 5136.
    platform: sigma
    severity: medium
    data_sources:
      - directory_service
      - windows
rules_count: 1
---

## Overview
This analytic identifies a Service Principal Name (SPN) added to a domain account and removed less than five minutes later. It utilizes Windows Security event 5136 to compare the earliest observed addition and deletion for each account and SPN, using event record IDs to establish chronological order when timestamps tie.

## Attack Chain
The monitor tracks attribute changes in Active Directory; the addition and rapid deletion of an SPN to a domain account is a behavior associated with potential Kerberoasting attempts.

## Impact
This activity may indicate an attempt to perform Kerberoasting against the targeted domain account.

## Recommendation
To implement this detection, ensure that Windows Security Event 5136 is being ingested. The Advanced Security Audit policy 'Audit Directory Services Changes' within 'DS Access' must be enabled, and a System Access Control List (SACL) must be configured for the relevant Active Directory objects to enable logging of attribute modifications.
