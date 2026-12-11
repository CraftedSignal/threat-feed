---
brief_id: brief-2026-11-29-kerberoasting-rc4
event_id: brief-2026-11-29-kerberoasting-rc4
revision: 1
activity_at: "2026-11-29T02:47:39Z"
title: Active Directory Kerberoasting via RC4 Encryption
slug: 2026-11-kerberoasting-rc4
description: This detection identifies potential Kerberoasting activity by monitoring Windows Event ID 4769 for Kerberos service ticket requests utilizing RC4 encryption.
date: "2026-11-29T02:47:39Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: likely
qa_status:
  verdict: pass
products:
  - Active Directory
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1558.003
    technique_name: Kerberoasting
    evidence: The following analytic detects potential Kerberoasting attacks by identifying Kerberos service ticket requests with RC4 encryption through Event ID 4769.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/kerberoasting_spn_request_with_rc4_encryption.yml
rules:
  - title: Detect Kerberoasting SPN Request with RC4 Encryption
    description: Detects Kerberos service ticket requests (Event ID 4769) that use RC4 encryption (0x17) with common ticket options utilized by Kerberoasting tools.
    platform: sigma
    severity: medium
    tactics:
      - credential_access
    techniques:
      - T1558.003
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Enable Audit Kerberos Authentication Service policy for Domain Controllers
      owner: IT Operations
      due: 48h
      evidence: Implementation requirements defined in the analytic documentation.
  hunt_leads:
    - lead: Identify anomalous spikes of RC4 Kerberos requests from a single user or service account
      technique_id: T1558.003
      data_needed:
        - Windows Event ID 4769
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: The analytic suggests adding throttling based on user and service_id to catch spikes.
---

## Overview

Kerberoasting is an attack technique that allows an adversary to request service tickets for domain-joined service accounts. By identifying requests for tickets encrypted with RC4 (TicketEncryptionType 0x17), security teams can detect potential attempts to harvest these tickets for offline password cracking. This activity, tracked as T1558.003, is a common precursor to privilege escalation and unauthorized lateral movement within Active Directory environments.

## Impact

If successful, Kerberoasting allows attackers to obtain service account credentials, which may be cracked offline to gain elevated privileges or maintain persistent access within the domain.

## Recommendation

- Enable the 'Audit Kerberos Authentication Service' policy under 'Account Logon' on Domain Controllers.
- Monitor Windows Event ID 4769 for ticket requests with TicketEncryptionType 0x17.
- Investigate accounts or service IDs that exhibit a high volume of these requests within short timeframes.
- Filter known benign activity from older legacy systems, such as NetApp, which may use RC4 by default.
