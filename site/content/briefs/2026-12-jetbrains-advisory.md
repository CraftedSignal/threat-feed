---
brief_id: brief-2026-12-16-jetbrains-advisory
event_id: brief-2026-12-16-jetbrains-advisory
revision: 1
activity_at: "2026-12-16T17:54:42Z"
title: 'JetBrains: Multiple product security updates'
slug: 2026-12-jetbrains-advisory
description: JetBrains has released security updates for the Bazel plugin, Exposed, and Hub products addressing vulnerabilities.
date: "2026-12-16T17:54:42Z"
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
  validation_status: Checked against source; verified vendor product versions.
tags:
  - product-news
  - informational
vendors:
  - JetBrains
products:
  - Bazel plugin
  - Exposed
  - Hub
product_versions:
  - product: Bazel plugin
    range: < 2026.3.2
  - product: Exposed
    range: < 1.6.2
  - product: Hub
    range: < 2026.3.2121
references:
  - https://cyber.gc.ca/en/alerts-advisories/jetbrains-security-advisory-av26-1272
  - https://www.jetbrains.com/privacy-security/issues-fixed/
  - https://blog.jetbrains.com/security/tag/security-bulletin/
action_plan:
  priority: elevated
  owners:
    - IT Operations
  immediate_actions:
    - action: Inventory environment for installations of Bazel plugin, Exposed, and Hub.
      owner: IT Operations
      due: 48h
      evidence: Source advisory identifies these specific products as affected.
  mitigation_plan:
    - priority: short_term
      action: 'Upgrade affected products to the latest versions: Bazel plugin 2026.3.2, Exposed 1.6.2, and Hub 2026.3.2121.'
      owner: IT Operations
      addresses: JetBrains Bazel plugin, Exposed, and Hub
      evidence: Source advisory lists these versions as the fix.
---

## Overview

JetBrains has disclosed security vulnerabilities affecting the Bazel plugin, Exposed, and Hub products. Users and administrators are advised to update to the latest versions to address these issues.

## Recommendation

Inventory systems for the affected JetBrains products and apply updates to the following versions or later:
- Bazel plugin: 2026.3.2
- Exposed: 1.6.2
- Hub: 2026.3.2121

Monitor the official JetBrains security advisories and security bulletin pages for further technical details as they become available.
