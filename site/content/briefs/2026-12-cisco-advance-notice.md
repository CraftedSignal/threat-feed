---
brief_id: brief-2026-12-11-cisco-advance-notice
event_id: brief-2026-12-11-cisco-advance-notice
revision: 1
activity_at: "2026-12-11T00:55:59Z"
title: Cisco Security Advisory Advance Notification for December 16, 2026
slug: 2026-12-cisco-advance-notice
description: Cisco has issued an advance notification for upcoming security advisories and software updates scheduled for December 16, 2026, affecting Secure Firewall ASA and FTD software.
date: "2026-12-11T00:55:59Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Content verified against the Cisco PSIRT advance notification.
tags:
  - informational
  - product-news
  - cisco
vendors:
  - Cisco
products:
  - Secure Firewall Adaptive Security Appliance (ASA) Software
  - Secure Firewall Threat Defense (FTD) Software
references:
  - https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-notice-j8koP0jH?vs_f=Cisco%20Security%20Advisory%26vs_cat=Security%20Intelligence%26vs_type=RSS%26vs_p=Cisco%20Advance%20Notification%20for%20Publication%20of%20December%2016,%202026,%20Security%20Advisories%26vs_k=1
  - https://blogs.cisco.com/security/strengthening-the-foundation-a-predictable-customer-focused-response-to-ai-accelerated-vulnerability-discovery
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all internet-facing and internal Cisco Secure Firewall ASA and FTD appliances.
      owner: IT Operations
      due: 24h
      evidence: Source confirms upcoming security advisories for these specific product lines.
---

## Overview

On December 16, 2026, the Cisco Product Security Incident Response Team (PSIRT) will publish security advisories and corresponding software fixes for the following products:

* Secure Firewall Adaptive Security Appliance (ASA) Software
* Secure Firewall Threat Defense (FTD) Software

Cisco has categorized the security impact of this release as Informational. Specific vulnerability details, affected versions, and precise remediation paths will be disclosed in the individual advisories on the scheduled date.

## Recommendation

* Inventory systems running Cisco Secure Firewall ASA and FTD software to prepare for the deployment of updates on December 16, 2026.
* Monitor the Cisco Security Advisories page for the release of official patches and vulnerability details upon publication.
* Review Cisco’s vulnerability disclosure guidelines regarding their approach to AI-accelerated vulnerability discovery as outlined in their official documentation.
