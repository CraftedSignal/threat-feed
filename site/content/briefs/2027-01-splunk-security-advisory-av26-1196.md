---
brief_id: brief-2027-01-02-splunk-security-advisory-av26-1196
event_id: brief-2027-01-02-splunk-security-advisory-av26-1196
revision: 1
activity_at: "2027-01-02T08:18:09Z"
title: 'Splunk: Multiple product vulnerabilities'
slug: 2027-01-splunk-security-advisory-av26-1196
description: Splunk has published multiple advisories addressing vulnerabilities across Splunk Enterprise, Splunk Enterprise Security, Splunk App for PCI Compliance, and Splunk SOAR.
date: "2027-01-02T08:18:09Z"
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
  validation_status: Checked against CCCS advisory AV26-1196 text
tags:
  - splunk
  - vulnerability
  - patch-management
vendors:
  - Splunk
products:
  - Splunk App for PCI Compliance
  - Splunk Enterprise
  - Splunk Enterprise Security
  - Splunk SOAR
product_versions:
  - product: Splunk App for PCI Compliance
    range: < 8.7.0
  - product: Splunk Enterprise
    range: < 10.6.1, < 10.4.5, < 10.2.9, < 10.0.12, < 9.4.17
  - product: Splunk Enterprise Security
    range: < 8.7.0
  - product: Splunk SOAR
    range: < 8.8.0
references:
  - https://cyber.gc.ca/en/alerts-advisories/splunk-security-advisory-av26-1196
  - https://advisory.splunk.com/advisories/SVD-2026-1106
  - https://advisory.splunk.com/advisories/SVD-2026-1108
  - https://advisory.splunk.com/advisories/SVD-2026-1103
  - https://advisory.splunk.com/
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all deployed Splunk Enterprise, Enterprise Security, PCI Compliance, and SOAR instances to identify versions requiring updates.
      owner: IT Operations
      due: 24h
      evidence: As of November 19, 2026, Splunk is affected by vulnerabilities in the following products
  mitigation_plan:
    - priority: immediate
      action: Upgrade Splunk Enterprise to version 10.6.1, 10.4.5, 10.2.9, 10.0.12, 9.4.17 or later.
      owner: IT Operations
      addresses: Splunk Enterprise
      evidence: Prior to 10.6.1, 10.4.5, 10.2.9, 10.0.12, 9.4.17
    - priority: immediate
      action: Upgrade Splunk Enterprise Security and Splunk App for PCI Compliance to version 8.7.0 or later.
      owner: IT Operations
      addresses: Splunk Enterprise Security and Splunk App for PCI Compliance
      evidence: Prior to 8.7.0
    - priority: immediate
      action: Upgrade Splunk SOAR to version 8.8.0 or later.
      owner: IT Operations
      addresses: Splunk SOAR
      evidence: Prior to 8.8.0
  gaps:
    - Detailed CVE identifiers and exploit details remain dependent on external Splunk advisories.
---

## Overview

The Canadian Centre for Cyber Security issued an advisory (AV26-1196) noting that multiple Splunk products are affected by vulnerabilities as of November 19, 2026. The affected products include Splunk Enterprise across several release branches, Splunk Enterprise Security, Splunk App for PCI Compliance, and Splunk SOAR. Administrators are urged to review the vendor advisories and apply the necessary updates.

## Recommendation

- Inventory all instances of Splunk Enterprise and upgrade to version 10.6.1, 10.4.5, 10.2.9, 10.0.12, 9.4.17, or later depending on the active release branch.
- Upgrade Splunk Enterprise Security to version 8.7.0 or later.
- Upgrade Splunk App for PCI Compliance to version 8.7.0 or later.
- Upgrade Splunk SOAR to version 8.8.0 or later.
- Review the vendor advisories linked under SVD-2026-1106, SVD-2026-1108, and SVD-2026-1103 for specific technical details and remediation steps.
