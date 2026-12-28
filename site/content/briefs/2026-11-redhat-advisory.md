---
brief_id: brief-2026-11-26-redhat-advisory
event_id: brief-2026-11-26-redhat-advisory
revision: 1
activity_at: "2026-11-26T20:31:30Z"
title: 'Red Hat products: Multiple security vulnerabilities'
slug: 2026-11-redhat-advisory
description: Red Hat has announced vulnerabilities across multiple versions of Red Hat Enterprise Linux, Red Hat Hardened Images, and OpenShift Container Platform.
date: "2026-11-26T20:31:30Z"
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
  validation_status: Information provided is high-level; vulnerability-specific validation cannot occur until Red Hat publishes detailed advisories.
tags:
  - product-news
  - informational
vendors:
  - Red Hat
products:
  - Red Hat Enterprise Linux (all versions)
  - Red Hat Hardened Images (all versions)
  - Red Hat OpenShift Container Platform (versions 4 and 5)
affected_os:
  - Red Hat Enterprise Linux 6
  - Red Hat Enterprise Linux 7
  - Red Hat Enterprise Linux 8
  - Red Hat Enterprise Linux 9
  - Red Hat Enterprise Linux 10
references:
  - https://cyber.gc.ca/en/alerts-advisories/red-hat-security-advisory-av26-1190
  - https://access.redhat.com/security/security-updates/security-advisories
action_plan:
  priority: enrich_before_decision
  owners:
    - IT Operations
    - CTI
  enrichment_needed:
    - item: CVE details and vulnerability impact
      owner: CTI
      reason: The advisory provides broad scope but no specific vulnerability details or CVEs.
      evidence: Red Hat security advisory (AV26-1190)
  mitigation_plan:
    - priority: short_term
      action: Monitor the Red Hat Security Advisory portal for updates regarding the affected products.
      owner: IT Operations
      addresses: All affected Red Hat products
      evidence: The Cyber Centre encourages users and administrators to review the provided web links and apply any necessary updates as they become available.
---

## Overview

On November 23, 2026, the Canadian Centre for Cyber Security (CCCS) reported that Red Hat is affected by security vulnerabilities impacting a wide range of its products. The advisory encompasses all versions of Red Hat Enterprise Linux (RHEL) from version 6 through 10, all versions of Red Hat Hardened Images, and all versions of Red Hat OpenShift Container Platform 4 and 5.

## Recommendation

Administrators and security teams should actively monitor the Red Hat Security Advisory portal for specific updates, individual CVE disclosures, and remediation instructions. Maintain an inventory of all affected Red Hat infrastructure and prepare to deploy patches as they are released by the vendor.
