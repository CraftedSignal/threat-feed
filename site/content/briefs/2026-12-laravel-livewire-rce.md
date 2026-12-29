---
brief_id: brief-2026-12-29-laravel-livewire-rce
event_id: brief-2026-12-29-laravel-livewire-rce
revision: 1
activity_at: "2026-12-29T13:07:49Z"
title: 'Laravel Livewire: Unauthenticated remote code execution (GHSA-cj62-77f8-5j8p)'
slug: 2026-12-laravel-livewire-rce
description: A critical vulnerability in the Laravel Livewire framework allows unauthenticated attackers to execute arbitrary PHP code by manipulating component state during updates.
date: "2026-12-29T13:07:49Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Content verified against the provided source material.
vendors:
  - Laravel
products:
  - Livewire
product_versions:
  - product: Livewire
    range: '>= 4.3.2, < 4.4.14'
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Livewire 4.3.2 through 4.4.13 allowed an unauthenticated attacker to get the server to sign crafted data that Livewire later trusted as type information during a component update, letting the attacker instantiate objects of arbitrary classes, which can execute arbitrary PHP code on the server.
    confidence_band: high
references:
  - https://thehackernews.com/2026/12/laravel-livewire-patches-critical-flaw.html
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Update Laravel Livewire to version 4.4.14 on all production instances.
      owner: IT Operations
      due: 24h
      evidence: It has been addressed in version 4.4.14 of the PHP package.
    - action: Rotate APP_KEY and stored database credentials if system compromise is suspected.
      owner: IT Operations
      due: 48h
      evidence: Users who suspect they may have been targeted prior to the upgrade are recommended to rotate their APP_KEY and other credentials stored in the configuration.
  hunt_leads:
    - lead: Investigate web server logs for suspicious POST requests to Livewire endpoints containing evidence of serialized objects or unusual type information in pagination parameters.
      technique_id: T1059
      data_needed:
        - Web server access logs (HTTP POST methods)
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: The flaw affects applications where an attacker can reach any Livewire component that uses the WithPagination trait.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to version 4.4.14
      owner: IT Operations
      addresses: GHSA-cj62-77f8-5j8p
      evidence: It has been addressed in version 4.4.14 of the PHP package.
---

## Overview

Laravel Livewire has released a patch for a critical security vulnerability, tracked as GHSA-cj62-77f8-5j8p. The issue arises from the use of unvalidated external input to dynamically load or invoke classes via reflection during component updates. 

An unauthenticated attacker can manipulate crafted data that Livewire trusts as type information, allowing them to instantiate arbitrary classes. This can be used to expose the application's APP_KEY and configuration, read database records, or execute arbitrary PHP code on the server. The vulnerability specifically affects applications using the WithPagination trait in Livewire components.

## Impact

Successful exploitation allows an unauthenticated attacker to achieve remote code execution, access sensitive configuration (such as the application's encryption keys), and read database content. This impact is possible on production deployments without specific custom configurations.

## Recommendation

- Upgrade to Laravel Livewire version 4.4.14 or later immediately.
- If potential compromise is suspected, rotate the application's APP_KEY and all other credentials stored in the configuration.
