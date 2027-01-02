---
brief_id: brief-2027-01-02-google-security-advisory-av26-1246
event_id: brief-2027-01-02-google-security-advisory-av26-1246
revision: 1
activity_at: "2027-01-02T08:37:17Z"
title: 'Google Chrome for Desktop: Security update advisory AV26-1246'
slug: 2027-01-google-security-advisory-av26-1246
description: Google has released an advisory addressing vulnerabilities affecting Stable Channel Chrome for Desktop versions prior to 159.0.8154.58/59 on Windows and Mac, and prior to 159.0.8154.58 on Linux.
date: "2027-01-02T08:37:17Z"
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
  validation_status: Checked against CCCS advisory source text
tags:
  - browser
  - chrome
  - software-update
vendors:
  - Google
products:
  - Chrome for Desktop (< 159.0.8154.58/59 (Windows/Mac), < 159.0.8154.58 (Linux))
references:
  - https://cyber.gc.ca/en/alerts-advisories/google-security-advisory-av26-1246
  - https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop_01009249016.html
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Upgrade Stable Channel Chrome for Desktop to 159.0.8154.59 or later on Windows and Mac, and 159.0.8154.58 or later on Linux
      owner: IT Operations
      due: 48h
      evidence: Stable Channel Chrome for Desktop Prior to 159.0.8154.58/59 (Windows/Mac), and 159.0.8154.58 (Linux)
  enrichment_needed:
    - item: Google Chrome Security Advisory details
      owner: CTI
      reason: Identify specific CVE numbers and vulnerability classes once published by Google
      evidence: Google Chrome Security Advisory link provided in advisory
  mitigation_plan:
    - priority: immediate
      action: Upgrade Google Chrome for Desktop to 159.0.8154.59 or later on Windows and Mac, and 159.0.8154.58 or later on Linux
      owner: IT Operations
      addresses: Chrome for Desktop versions prior to 159.0.8154.58/59
      evidence: Prior to 159.0.8154.58/59 (Windows/Mac), and 159.0.8154.58 (Linux)
  gaps:
    - Lack of specific CVE identifiers in the source advisory
---

## Overview

On December 9, 2026, the Canadian Centre for Cyber Security published advisory AV26-1246, noting that Google Chrome for Desktop is affected by vulnerabilities. The advisory covers Stable Channel Chrome for Desktop versions prior to 159.0.8154.58/59 on Windows and Mac, and prior to 159.0.8154.58 on Linux. Users and administrators are urged to review the vendor advisory and apply necessary updates.

## Recommendation

- Update Stable Channel Chrome for Desktop to 159.0.8154.59 or later on Windows and Mac, and 159.0.8154.58 or later on Linux.
- Inventory all desktop systems running Google Chrome to identify unpatched installations prior to the specified release versions.
