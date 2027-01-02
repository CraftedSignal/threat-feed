---
brief_id: brief-2027-01-02-vmware-security-advisory-av26-1279
event_id: brief-2027-01-02-vmware-security-advisory-av26-1279
revision: 2
activity_at: "2027-01-02T18:03:58Z"
revision_history:
  - revision: 2
    at: "2027-01-02T18:44:04Z"
    checksum: sha256:24ed5948a4282dd6a095fc108142a3ba50717803accf874a6155eca92d7f1b8e
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'VMware: Multiple vulnerabilities in ESX, vSphere Foundation, Cloud Foundation, Workstation, Fusion, and Remote Console (CVE-2026-149556, CVE-2026-149557, CVE-2026-149558, CVE-2026-149559, CVE-2026-149560, CVE-2026-149561, CVE-2026-149562, CVE-2026-149563, CVE-2026-149564, CVE-2026-149565, CVE-2026-149566, CVE-2026-149567, CVE-2026-149568)'
slug: 2027-01-vmware-security-advisory-av26-1279
description: Multiple vulnerabilities affecting VMware products including ESX, vSphere Foundation, Cloud Foundation, Workstation, Fusion, and Remote Console have been addressed by Broadcom, with CVE-2026-149566 added to the CISA Known Exploited Vulnerabilities Catalog.
date: "2027-01-02T18:03:58Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2027-01-02T18:03:58Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: almost certain
qa_status:
  verdict: pass
  validation_status: Checked against CCCS advisory AV26-1279 and supplied CVE data snippets.
tags:
  - vulnerability
  - virtualization
  - cisa-kev
vendors:
  - Broadcom
products:
  - VMware Cloud Foundation (< 5.2.5 and prior to ESXi-9.1.2.0-25946735 or ESXi-9.0.2.0200-25953133)
  - VMware ESX (< ESXi80U3m-25926933)
  - VMware Fusion
  - VMware Remote Console
  - VMware Telco Cloud Platform
  - VMware vSphere Foundation (prior to ESXi-9.1.2.0-25946735 or ESXi-9.0.2.0200-25953133)
  - VMware Workstation
product_versions:
  - product: VMware Fusion
    range: < 26H2
  - product: VMware Remote Console
    range: < 13.1.2
  - product: VMware Telco Cloud Platform
    range: 5.0.x, 5.1.x
  - product: VMware Workstation
    range: < 26H2
cves:
  - id: CVE-2026-149556
    kev_status: "false"
  - id: CVE-2026-149557
    kev_status: "false"
  - id: CVE-2026-149558
    kev_status: "false"
  - id: CVE-2026-149559
    kev_status: "false"
  - id: CVE-2026-149560
    kev_status: "false"
  - id: CVE-2026-149561
    kev_status: "false"
  - id: CVE-2026-149562
    kev_status: "false"
  - id: CVE-2026-149563
    kev_status: "false"
  - id: CVE-2026-149564
    kev_status: "false"
  - id: CVE-2026-149565
    kev_status: "false"
  - id: CVE-2026-149566
    epss: 0.04528
    kev: true
    kev_status: "true"
  - id: CVE-2026-149567
    kev_status: "false"
  - id: CVE-2026-149568
    epss: 0.01162
    kev_status: "false"
references:
  - https://cyber.gc.ca/en/alerts-advisories/vmware-security-advisory-av26-1279
  - https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39937
  - https://support.broadcom.com/web/ecx/security-advisory
  - https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-149566
  - https://cveawg.mitre.org/api/cve/CVE-2026-149556
  - https://cveawg.mitre.org/api/cve/CVE-2026-149557
  - https://cveawg.mitre.org/api/cve/CVE-2026-149558
  - https://cveawg.mitre.org/api/cve/CVE-2026-149559
  - https://cveawg.mitre.org/api/cve/CVE-2026-149560
  - https://cveawg.mitre.org/api/cve/CVE-2026-149561
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - CTI
  immediate_actions:
    - action: Inventory all VMware ESX, vSphere Foundation, Cloud Foundation, Workstation, Fusion, and Remote Console assets across the environment.
      owner: IT Operations
      due: 24h
      evidence: CCCS advisory AV26-1279 listing affected VMware products.
    - action: Apply available security updates and patches from VMSA-2026-0012 to remediate CVE-2026-149556 through CVE-2026-149568, prioritizing CVE-2026-149566.
      owner: IT Operations
      due: 24h
      evidence: CISA added CVE-2026-149566 to the KEV catalog and Broadcom released VMSA-2026-0012.
  enrichment_needed:
    - item: CVE-2026-149562 through CVE-2026-149568 details and specific fixed versions
      owner: CTI
      reason: Ensure complete coverage of all vulnerabilities listed in VMSA-2026-0012.
      evidence: References point to VMSA-2026-0012 for secondary CVE identifiers.
  mitigation_plan:
    - priority: immediate
      action: Upgrade VMware ESX 8.0 to ESXi80U3m-25926933 or later.
      owner: IT Operations
      addresses: CVE-2026-149556
      evidence: CNA data and advisory specify ESXi80U3m-25926933 as the fix for VMware ESX 8.0.
    - priority: immediate
      action: Upgrade VMware ESX 9.1.x.x to ESXi-9.1.2.0-25946735 or later.
      owner: IT Operations
      addresses: CVE-2026-149556
      evidence: CNA data specifies ESXi-9.1.2.0-25946735 as the fix for VMware ESX 9.1.x.x.
    - priority: immediate
      action: Upgrade VMware ESX 9.0.x.x to ESXi-9.0.2.0200-25953133 or later.
      owner: IT Operations
      addresses: CVE-2026-149556
      evidence: CNA data specifies ESXi-9.0.2.0200-25953133 as the fix for VMware ESX 9.0.x.x.
    - priority: immediate
      action: Upgrade VMware Workstation and Fusion 26H1 to 26H2 or later.
      owner: IT Operations
      addresses: CVE-2026-149556, CVE-2026-149557, CVE-2026-149558, CVE-2026-149559, CVE-2026-149560, CVE-2026-149561
      evidence: CNA data specifies 26H2 as the fix for Workstation and Fusion 26H1.
    - priority: immediate
      action: Upgrade VMware Cloud Foundation 5.x to 5.2.5 or later.
      owner: IT Operations
      addresses: CVE-2026-149556
      evidence: CNA data specifies version 5.2.5 as the fix for VMware Cloud Foundation 5.x.
    - priority: immediate
      action: Upgrade VMware Remote Console to 13.1.2 or later.
      owner: IT Operations
      addresses: VMware Remote Console vulnerabilities
      evidence: CCCS advisory lists Remote Console prior to 13.1.2 as affected.
  gaps:
    - Exact telemetry fields for host-level exploitation attempts of guest-to-host virtualization escape vulnerabilities are environment-dependent.
---

## Overview

VMware products are affected by multiple vulnerabilities addressed across various advisories, including VMSA-2026-0012, covering CVE-2026-149556, CVE-2026-149557, CVE-2026-149558, CVE-2026-149559, CVE-2026-149560, CVE-2026-149561, CVE-2026-149562, CVE-2026-149563, CVE-2026-149564, CVE-2026-149565, CVE-2026-149566, CVE-2026-149567, and CVE-2026-149568. Specific documented issues include a heap out-of-bounds memory access vulnerability in the SVGA device (CVE-2026-149556), a heap-overflow vulnerability in the 9PFS shared folders feature (CVE-2026-149557), an out-of-bounds write vulnerability in the VMXNET3 virtual network adapter (CVE-2026-149558), a reparse point abuse vulnerability in the HGFS shared folders feature on Windows (CVE-2026-149559), and local privilege escalation vulnerabilities in the VMware Authorization Service (CVE-2026-149560, CVE-2026-149561). On December 30, 2026, CISA added CVE-2026-149566 to the Known Exploited Vulnerabilities Catalog.

## Impact

Exploitation of these vulnerabilities allows malicious actors to execute code on the host, perform unauthorized file read, write, create, or delete operations outside shared folders, or escalate local privileges to SYSTEM. CVE-2026-149566 is under active exploitation in the wild as noted by CISA.

## Recommendation

Review the provided web links and apply necessary updates as they become available. Upgrade VMware ESX, vSphere Foundation, Cloud Foundation, Workstation, Fusion, and Remote Console deployments to their respective fixed releases as detailed in VMSA-2026-0012.
