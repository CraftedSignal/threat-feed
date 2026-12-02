---
brief_id: brief-2026-12-02-ansible-tower-vulnerabilities
event_id: brief-2026-12-02-ansible-tower-vulnerabilities
revision: 1
activity_at: "2026-12-02T11:22:24Z"
title: 'Red Hat Ansible Tower: Multiple Vulnerabilities'
slug: 2026-12-ansible-tower-vulnerabilities
description: Red Hat Ansible Tower contains multiple vulnerabilities allowing local or remote attackers to perform information disclosure or privilege escalation.
date: "2026-12-02T11:22:24Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: likely
qa_status:
  verdict: pass
vendors:
  - Red Hat
products:
  - Ansible Tower
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Ein lokaler oder entfernter Angreifer kann mehrere Schwachstellen in Ansible Tower ausnutzen, um Informationen offenzulegen oder seine Privilegien zu erweitern.
    confidence_band: high
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2022-1352
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory Ansible Tower installations.
      owner: IT Operations
      due: 48h
      evidence: Affected product identified by BSI advisory.
  hunt_leads:
    - lead: Monitor Ansible Tower process execution logs for anomalous child processes or unauthorized access to sensitive configuration files that deviate from established automation workflows, specifically focusing on sessions originating from non-authorized users or unexpected network locations.
      technique_id: T1068
      data_needed:
        - Ansible Tower audit logs
        - Process creation events
        - Access logs for system/configuration files
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Ein lokaler oder entfernter Angreifer kann mehrere Schwachstellen in Ansible Tower ausnutzen, um Informationen offenzulegen oder seine Privilegien zu erweitern.
  mitigation_plan:
    - priority: medium_term
      action: Monitor Red Hat official channels for specific patch releases.
      owner: IT Operations
      addresses: Ansible Tower
      evidence: Source confirms vulnerabilities in the product that require remediation.
---

## Overview

The BSI has reported multiple vulnerabilities affecting Ansible Tower. These vulnerabilities can be exploited by local or remote attackers to disclose sensitive information or escalate privileges on the target system. Specific CVE identifiers and version-specific technical details were not disclosed in the primary advisory.

## Recommendation

- Inventory all instances of Ansible Tower within the environment.
- Monitor the Red Hat product security portal for official security advisories and patch releases associated with these vulnerabilities.
- Apply vendor-supplied security updates as soon as they are made available.
