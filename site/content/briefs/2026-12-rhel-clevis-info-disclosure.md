---
brief_id: brief-2026-12-02-rhel-clevis-info-disclosure
event_id: brief-2026-12-02-rhel-clevis-info-disclosure
revision: 1
activity_at: "2026-12-02T11:20:46Z"
title: 'Red Hat Enterprise Linux (Clevis): Information Disclosure Vulnerabilities'
slug: 2026-12-rhel-clevis-info-disclosure
description: Multiple vulnerabilities in the Clevis package for Red Hat Enterprise Linux may allow a local attacker to perform information disclosure.
date: "2026-12-02T11:20:46Z"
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
  - Enterprise Linux (Clevis package)
affected_os:
  - Red Hat Enterprise Linux
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4871
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all RHEL instances running the clevis package
      owner: IT Operations
      due: 48h
      evidence: Source confirms vulnerabilities in the Clevis package for RHEL.
  hunt_leads:
    - lead: Monitor for unauthorized local access or suspicious package manipulation on systems using Clevis for automated disk decryption.
      data_needed:
        - system_audit_logs
        - process_creation
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Exploitation requires a local attacker to access the system.
---

## Overview

Multiple vulnerabilities have been identified in the Clevis automated encryption framework used within Red Hat Enterprise Linux. The vulnerabilities are exploitable by a local attacker to result in the disclosure of sensitive information. At this time, specific CVE identifiers and affected versions were not provided by the advisory.

## Recommendation

- Inventory systems running the Clevis package, which is commonly used for automated LUKS disk decryption.
- Monitor Red Hat security advisories for the release of patched versions of the Clevis package.
- Restrict local access to systems where Clevis is deployed to trusted users only, as these flaws require local access to exploit.
