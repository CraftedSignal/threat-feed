---
brief_id: brief-2026-12-02-ansible-tower-vulnerabilities
event_id: brief-2026-12-02-ansible-tower-vulnerabilities
revision: 2
activity_at: "2026-12-02T11:26:59Z"
revision_history:
  - revision: 2
    at: "2026-12-02T11:26:59Z"
    checksum: sha256:9bfceae410ddea71a18dd5e24054482c2158f1bbf61b987621645e27504b3b6f
    summary: added coverage for Ansible Tower
    changed_fields:
      - action_plan
      - lastmod
      - references
      - severity
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4912
title: 'Red Hat Ansible Tower: Multiple Vulnerabilities'
slug: 2026-12-ansible-tower-vulnerabilities
description: Red Hat Ansible Tower contains multiple vulnerabilities allowing local or remote attackers to perform information disclosure or privilege escalation.
date: "2026-12-02T11:22:24Z"
lastmod: "2026-12-02T11:25:00Z"
type: advisory
types:
  - advisory
severities:
  - high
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
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4912
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
    - CTI
  immediate_actions:
    - action: Inventory Ansible Tower installations.
      owner: IT Operations
      due: 48h
      evidence: Affected product identified by BSI advisory.
    - action: Inventory all Red Hat Ansible Tower installations to assess exposure surface.
      owner: IT Operations
      due: 48h
      evidence: Source identifies Ansible Tower as the affected product.
  enrichment_needed:
    - item: CVE identifiers associated with WID-SEC-2026-4912
      owner: CTI
      reason: Vulnerabilities lack specific CVE identifiers in the BSI notice.
      evidence: Source provides only the advisory identifier.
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
  gaps:
    - Missing CVE metadata, affected version ranges, and specific remediation patches.
updates:
  - at: "2026-12-02T11:25:00Z"
    level: L2
    summary: added coverage for Ansible Tower
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4912
---

## Overview

The BSI has reported multiple vulnerabilities affecting Ansible Tower. These vulnerabilities can be exploited by local or remote attackers to disclose sensitive information or escalate privileges on the target system. Specific CVE identifiers and version-specific technical details were not disclosed in the primary advisory.

## Recommendation

- Inventory all instances of Ansible Tower within the environment.
- Monitor the Red Hat product security portal for official security advisories and patch releases associated with these vulnerabilities.
- Apply vendor-supplied security updates as soon as they are made available.
