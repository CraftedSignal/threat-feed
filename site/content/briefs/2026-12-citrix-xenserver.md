---
brief_id: brief-2026-12-02-citrix-xenserver
event_id: brief-2026-12-02-citrix-xenserver
revision: 1
activity_at: "2026-12-02T21:30:57Z"
title: Citrix XenServer multiple security vulnerabilities (CVE-2026-119781, CVE-2026-119782, CVE-2026-137709)
slug: 2026-12-citrix-xenserver
description: Citrix has released security updates for XenServer versions 8.4 and 9 to address vulnerabilities tracked as CVE-2026-119781, CVE-2026-119782, and CVE-2026-137709.
date: "2026-12-02T21:30:57Z"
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
  likelihood: likely
qa_status:
  verdict: pass
vendors:
  - Citrix
products:
  - XenServer
product_versions:
  - product: XenServer
    range: 8.4, 9
cves:
  - id: CVE-2026-119781
    kev_status: "false"
  - id: CVE-2026-119782
    kev_status: "false"
  - id: CVE-2026-137709
    kev_status: "false"
references:
  - https://cyber.gc.ca/en/alerts-advisories/citrix-security-advisory-av26-1223
  - https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697381
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  mitigation_plan:
    - priority: immediate
      action: Apply Citrix security updates for XenServer 8.4 and 9 to address CVE-2026-119781, CVE-2026-119782, and CVE-2026-137709
      owner: IT Operations
      addresses: CVE-2026-119781, CVE-2026-119782, CVE-2026-137709
      evidence: 'As of November 30, 2026, Citrix is affected by vulnerabilities in the following product: XenServer 8.4 and Version 9.'
---

## Overview

Citrix released security updates for XenServer versions 8.4 and 9 to address multiple vulnerabilities identified as CVE-2026-119781, CVE-2026-119782, and CVE-2026-137709. The Cyber Centre advises administrators to review the vendor's documentation and apply the necessary updates to secure affected systems.

## Recommendation

- Review the Citrix Security Update article for CVE-2026-119781, CVE-2026-119782, and CVE-2026-137709 at https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697381.
- Apply the recommended vendor patches for XenServer 8.4 and 9 as specified by Citrix.
