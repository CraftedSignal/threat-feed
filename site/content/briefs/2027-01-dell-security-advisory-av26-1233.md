---
brief_id: brief-2027-01-02-dell-security-advisory-av26-1233
event_id: brief-2027-01-02-dell-security-advisory-av26-1233
revision: 1
activity_at: "2027-01-02T08:17:35Z"
title: Dell Secure Connect Gateway Virtual Edition Multiple Vulnerabilities
slug: 2027-01-dell-security-advisory-av26-1233
description: Dell has released a security advisory addressing multiple vulnerabilities affecting Secure Connect Gateway - Virtual Edition prior to version 5.36.00.16.
date: "2027-01-02T08:17:35Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Checked against CCCS advisory AV26-1233 and Dell advisory link.
tags:
  - vulnerability
  - patch
  - gateway
vendors:
  - Dell
products:
  - Secure Connect Gateway - Virtual Edition
product_versions:
  - product: Secure Connect Gateway - Virtual Edition
    range: < 5.36.00.16
references:
  - https://cyber.gc.ca/en/alerts-advisories/dell-security-advisory-av26-1233
  - https://www.dell.com/support/kbdoc/en-ca/000534756/dsa-2026-507-security-update-for-dell-secure-connect-gateway-virtual-edition-multiple-vulnerabilities-version-2
  - https://www.dell.com/support/security/en-ca
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Review internal asset inventories for deployed instances of Secure Connect Gateway - Virtual Edition
      owner: IT Operations
      due: 24h
      evidence: Dell is affected by vulnerabilities in Secure Connect Gateway - Virtual Edition Prior to 5.36.00.16
  mitigation_plan:
    - priority: immediate
      action: Upgrade Secure Connect Gateway - Virtual Edition to version 5.36.00.16 or later
      owner: IT Operations
      addresses: Secure Connect Gateway - Virtual Edition prior to 5.36.00.16
      evidence: Prior to 5.36.00.16
  gaps:
    - Lack of granular CVE details and technical mechanics in the notification
---

## Overview

Dell published an advisory regarding multiple vulnerabilities affecting Secure Connect Gateway - Virtual Edition prior to version 5.36.00.16. The Canadian Centre for Cyber Security encourages administrators to review the provided vendor documentation and apply the necessary updates as they become available.

## Recommendation

Upgrade Secure Connect Gateway - Virtual Edition to version 5.36.00.16 or later in accordance with Dell advisory DSA-2026-507.
