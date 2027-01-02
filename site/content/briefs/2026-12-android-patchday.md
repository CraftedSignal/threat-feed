---
brief_id: brief-2026-12-08-android-patchday
event_id: brief-2026-12-08-android-patchday
revision: 4
activity_at: "2027-01-02T03:18:37Z"
revision_history:
  - revision: 2
    at: "2026-12-09T03:06:52Z"
    checksum: sha256:6e68e322d86d3ca9320335786c3c24e3f58314b753d720842b27808cf0466be0
    summary: added coverage for Android
    changed_fields:
      - action_plan
      - content
      - lastmod
      - references
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://cyber.gc.ca/en/alerts-advisories/android-security-advisory-december-2026-monthly-rollup-av26-1240
  - revision: 3
    at: "2027-01-02T03:18:37Z"
    checksum: sha256:bf926f25631c59ac5e0325fd55ec4d78d7ba73da210c55e94743e110be9f0b93
    summary: added CVE-2026-104156 +20; OS android
    changed_fields:
      - affected_os
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-55260
  - revision: 4
    at: "2027-01-02T04:33:27Z"
    checksum: sha256:88fe952235728ccc53e7a3f7861cf6c08cca416837f4afcaa73e9991d306fe41
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Google Android: December 2026 security updates'
slug: 2026-12-android-patchday
description: The Canadian Centre for Cyber Security (CCCS) advises users and administrators to review and apply the December 2026 security updates for Android devices.
date: "2026-12-08T16:02:18Z"
lastmod: "2027-01-02T03:17:27Z"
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
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:o:qualcomm:5g_fixed_wireless_access_platform_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:9205_lte_modem_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:9205s_modem_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:aqt1000_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:ar8031_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:c-v2x_9150_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:csra6620_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:csra6640_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:csrb31024_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:fastconnect_6200_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:fastconnect_6700_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:fastconnect_6800_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:fastconnect_6900_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:fastconnect_7800_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:flight_rb5_5g_platform_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:fsm100_platform_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:g1_gen_1_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:g2_gen_1_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:g3x_gen_2_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:qualcomm:iq-615_firmware:-:*:*:*:*:*:*:*
tags:
  - informational
  - product-news
vendors:
  - Google
products:
  - Android
affected_os:
  - Android
cve_verification:
  CVE-2026-19096:
    status: verified
    source: nvd
    checked_at: 2027-01-02T03:17:20.860391355Z
  CVE-2026-25267:
    status: verified
    source: nvd
    checked_at: 2027-01-02T03:17:21.104137071Z
  CVE-2026-55260:
    status: verified
    source: nvd
    checked_at: 2027-01-02T03:17:22.261253943Z
  CVE-2026-55268:
    status: verified
    source: nvd
    checked_at: 2027-01-02T03:17:23.324859157Z
  CVE-2026-55281:
    status: verified
    source: nvd
    checked_at: 2027-01-02T03:17:24.340345261Z
  CVE-2026-55284:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:24.601152077Z
  CVE-2026-58820:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:24.778585765Z
  CVE-2026-58860:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:24.953228552Z
  CVE-2026-58872:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:25.128484389Z
  CVE-2026-59034:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:25.304415457Z
  CVE-2026-59049:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:25.479362794Z
  CVE-2026-59050:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:25.663328581Z
  CVE-2026-59051:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:25.912403517Z
  CVE-2026-59054:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:26.086391255Z
  CVE-2026-59055:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:26.259945892Z
  CVE-2026-59056:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:26.434577139Z
  CVE-2026-59061:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:26.610927377Z
  CVE-2026-59062:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:26.790368134Z
  CVE-2026-59063:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:26.965510931Z
  CVE-2026-74915:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:27.138317629Z
  CVE-2026-104156:
    status: verified
    source: nvd
    checked_at: 2027-01-02T03:17:19.655753843Z
cves:
  - id: CVE-2026-55260
    cvss: 7.5
    epss: 0.00598
    kev_status: "false"
  - id: CVE-2026-58860
    kev_status: "false"
  - id: CVE-2026-59054
    kev_status: "false"
  - id: CVE-2026-59034
    kev_status: "false"
  - id: CVE-2026-59056
    kev_status: "false"
  - id: CVE-2026-59050
    kev_status: "false"
  - id: CVE-2026-59063
    kev_status: "false"
  - id: CVE-2026-55268
    cvss: 8.8
    epss: 0.00252
    kev_status: "false"
  - id: CVE-2026-58820
    epss: 0.00074
    kev_status: "false"
  - id: CVE-2026-59062
    epss: 0.00744
    kev_status: "false"
  - id: CVE-2026-59055
    kev_status: "false"
  - id: CVE-2026-104156
    cvss: 8.8
    epss: 0.00308
    kev_status: "false"
  - id: CVE-2026-59061
    kev_status: "false"
  - id: CVE-2026-55281
    cvss: 4.6
    epss: 0.00216
    kev_status: "false"
  - id: CVE-2026-55284
    kev_status: "false"
  - id: CVE-2026-58872
    kev_status: "false"
  - id: CVE-2026-59049
    kev_status: "false"
  - id: CVE-2026-59051
    kev_status: "false"
  - id: CVE-2026-19096
    cvss: 7.1
    epss: 0.00266
    kev_status: "false"
  - id: CVE-2026-74915
    kev_status: "false"
  - id: CVE-2026-25267
    cvss: 7.8
    epss: 0.00063
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5049
  - https://cyber.gc.ca/en/alerts-advisories/android-security-advisory-december-2026-monthly-rollup-av26-1240
  - https://source.android.com/docs/security/bulletin/2026/2026-12-01
  - https://nvd.nist.gov/vuln/detail/CVE-2026-55260
action_plan:
  priority: elevated
  owners:
    - IT Operations
  immediate_actions:
    - action: Review the December 2026 Android Security Bulletin and apply available updates to managed Android devices
      owner: IT Operations
      due: 48h
      evidence: The Cyber Centre encourages users and administrators to review the provided web link and apply any necessary updates as they become available.
  mitigation_plan:
    - priority: immediate
      action: Deploy the December 2026 Android security update to all managed devices.
      owner: Mobile Device Management Team
      evidence: The advisory indicates the release of the December 2026 Android patchday to address security vulnerabilities.
updates:
  - at: "2026-12-09T03:02:50Z"
    level: L1
    summary: added coverage for Android
    sources:
      - cccs
    source_urls:
      - https://cyber.gc.ca/en/alerts-advisories/android-security-advisory-december-2026-monthly-rollup-av26-1240
  - at: "2027-01-02T03:17:27Z"
    level: L2
    summary: added CVE-2026-104156 +20; OS android
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-55260
---

## Overview

The Canadian Centre for Cyber Security (CCCS) has issued an advisory regarding the December 2026 Android security bulletin. Android has released patches to address multiple vulnerabilities affecting Android devices. The Cyber Centre advises users and administrators to review the Android Security Bulletin for December 2026 and apply updates as they become available to ensure devices are protected against reported security risks.

## Recommendation

- Review the official Android Security Bulletin for December 2026 for details on addressed vulnerabilities and impacted versions.
- Apply available security updates to all Android devices as soon as possible.
