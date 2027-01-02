---
brief_id: brief-2027-01-02-google-security-advisory-av26-1246
event_id: brief-2027-01-02-google-security-advisory-av26-1246
revision: 2
activity_at: "2027-01-02T09:13:18Z"
revision_history:
  - revision: 2
    at: "2027-01-02T09:13:18Z"
    checksum: sha256:fc74d7f91c1ac11a0b71943264cda2bbb17a6fdd068205c05c771e384dbf7003
    summary: added coverage for Chrome (< 159.0.8154.58) +1 products
    changed_fields:
      - action_plan
      - affected_products
      - affected_vendors
      - content
      - cpes
      - cves
      - lastmod
      - priority_signals
      - references
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-148069
title: 'Google Chrome: Improper input validation in Network (CVE-2026-148069)'
slug: 2027-01-google-security-advisory-av26-1246
description: Google Chrome prior to 159.0.8154.58 is affected by an improper input validation vulnerability in Network that allows a remote attacker to obtain sensitive information via crafted network traffic.
date: "2027-01-02T08:37:17Z"
lastmod: "2027-01-02T09:12:21Z"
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
cpes:
  - cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*
tags:
  - browser
  - chrome
  - software-update
  - vulnerability
  - information-disclosure
vendors:
  - Google
  - Microsoft
products:
  - Chrome
  - Chrome for Desktop (< 159.0.8154.58/59 (Windows/Mac), < 159.0.8154.58 (Linux))
  - Edge (Chromium-based)
product_versions:
  - product: Chrome
    range: < 159.0.8154.58
cves:
  - id: CVE-2026-148069
    cvss: 5.3
    epss: 0.00572
    kev_status: "false"
references:
  - https://cyber.gc.ca/en/alerts-advisories/google-security-advisory-av26-1246
  - https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop_01009249016.html
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-148069
  - https://cveawg.mitre.org/api/cve/CVE-2026-148069
  - https://chromereleases.googleblog.com/2026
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
    - action: Upgrade Google Chrome to 159.0.8154.58 or later across all endpoints.
      owner: IT Operations
      due: 7d
      evidence: 'CVE-2026-148069 / Chrome: fixed release 159.0.8154.58 (affected < 159.0.8154.58)'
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
    - priority: short_term
      action: Upgrade Google Chrome to 159.0.8154.58 or later.
      owner: IT Operations
      addresses: CVE-2026-148069
      evidence: Improper input validation in Network in Google Chrome prior to 159.0.8154.58 allowed a remote attacker to obtain sensitive information via crafted network traffic.
  gaps:
    - Lack of specific CVE identifiers in the source advisory
updates:
  - at: "2027-01-02T09:12:21Z"
    level: L2
    summary: added coverage for Chrome (< 159.0.8154.58) +1 products
    sources:
      - msrc
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-148069
---

## Overview

Google Chrome prior to version 159.0.8154.58 contains an improper input validation vulnerability in the Network component, tracked as CVE-2026-148069. According to the CVE description and vendor advisories, this flaw allows a remote attacker to obtain sensitive information via crafted network traffic. The Chromium security severity is rated as Medium. Microsoft Edge (Chromium-based), which ingests Chromium, also addresses this underlying vulnerability.

## Impact

Successful exploitation of CVE-2026-148069 allows a remote attacker to obtain sensitive information through crafted network traffic.

## Recommendation

Upgrade Google Chrome to version 159.0.8154.58 or later to remediate CVE-2026-148069. For Chromium-based browsers such as Microsoft Edge, apply vendor-supplied updates as documented in the official release channels.
