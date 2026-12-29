---
brief_id: brief-2026-12-11-ecovacs-robot-vulnerabilities
event_id: brief-2026-12-11-ecovacs-robot-vulnerabilities
revision: 1
activity_at: "2026-12-11T22:38:18Z"
title: 'ECOVACS Robot Vacuums and Lawnmowers: Multiple Critical Vulnerabilities'
slug: 2026-12-ecovacs-robot-vulnerabilities
description: ECOVACS robot vacuums and lawnmowers are affected by multiple critical vulnerabilities, including deterministic root passwords, command injection via Bluetooth, and insecure TLS certificate validation, which may allow for complete device takeover and unauthorized access to live video and audio.
date: "2026-12-11T22:38:18Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
cpes:
  - cpe:2.3:a:ecovacs:home:*:*:*:*:*:android:*:*
  - cpe:2.3:a:ecovacs:home:*:*:*:*:*:iphone_os:*:*
  - cpe:2.3:o:ecovacs:airbot_andy_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:airbot_ava_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:airbot_z1_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_900_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_n10_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_n8_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_n9_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_t10_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_t10_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_t10_omni_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_t10_plus_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_t10_turbo_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_t20_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_t30_omni_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_t30s_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_t8_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_t9_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x1_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x1_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x1_omni_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x1_plus_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x1_pro_omni_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x1_turbo_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x1e_omni_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x1s_pro_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x1s_pro_plus_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x2_combo_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x2_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x2_omni_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x2_pro_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x2s_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x5_pro_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x5_pro_plus_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:deebot_x5_pro_ultra_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:goat_g1-2000_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:goat_g1-800_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:goat_g1_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:goat_g1_firmware:-:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:gx-600_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:ecovacs:mate_x_firmware:*:*:*:*:*:*:*:*
tags:
  - vulnerability
  - iot
  - remote-code-execution
  - credential-exposure
vendors:
  - ECOVACS
products:
  - DEEBOT T30 OMNI
  - DEEBOT T30S
  - DEEBOT X2 COMBO
  - DEEBOT X2 OMNI
  - DEEBOT X2S
  - DEEBOT X5 PRO
  - DEEBOT X5 PRO PLUS
  - DEEBOT X5 PRO ULTRA
  - ECOVACS HOME
  - GOAT G1
  - GOAT G1-2000
  - GOAT G1-800
  - GOAT GX-600
product_versions:
  - product: DEEBOT T30 OMNI
    range: < 1.93.0
  - product: DEEBOT T30S
    range: < 1.95.0
  - product: DEEBOT X2 COMBO
    range: < 1.81.10
  - product: DEEBOT X2 OMNI
    range: < 1.76.6
  - product: DEEBOT X2S
    range: < 1.49.0
  - product: DEEBOT X5 PRO
    range: < 1.70.0
  - product: DEEBOT X5 PRO PLUS
    range: < 1.38.0
  - product: DEEBOT X5 PRO ULTRA
    range: < 1.17.0
  - product: ECOVACS HOME
    range: < 3.0.2
  - product: GOAT G1
    range: < 1.36.187
  - product: GOAT G1-2000
    range: < 1.36.187
  - product: GOAT G1-800
    range: < 1.36.187
  - product: GOAT GX-600
    range: < 1.2.120
cves:
  - id: CVE-2024-11147
    cvss: 7.6
    epss: 0.00413
    kev_status: "false"
  - id: CVE-2024-12078
    cvss: 6.3
    epss: 0.00341
    kev_status: "false"
  - id: CVE-2024-52325
    cvss: 9.6
    epss: 0.03127
    kev_status: "false"
  - id: CVE-2024-52327
    cvss: 6.5
    epss: 0.00485
    kev_status: "false"
  - id: CVE-2024-52328
    cvss: 2.3
    epss: 0.00215
    kev_status: "false"
  - id: CVE-2024-52329
    cvss: 7.4
    epss: 0.00384
    kev_status: "false"
  - id: CVE-2024-52330
    cvss: 7.4
    epss: 0.00352
    kev_status: "false"
  - id: CVE-2024-52331
    cvss: 7.5
    epss: 0.00223
    kev_status: "false"
references:
  - https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/IT/white/2025/va-25-022-01.json
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all deployed ECOVACS devices and verify current firmware versions against listed fixed releases.
      owner: IT Operations
      due: 48h
  mitigation_plan:
    - priority: immediate
      action: Upgrade ECOVACS HOME mobile application to at least 3.0.2.
      owner: IT Operations
      addresses: CVE-2024-52327, CVE-2024-52329
      evidence: Source documentation specifies version 3.0.2 for ECOVACS HOME.
    - priority: short_term
      action: Update robot firmware for identified affected models to the specified minimum versions (e.g., 1.36.187 for GOAT G1).
      owner: IT Operations
      addresses: CVE-2024-52325, CVE-2024-52330
      evidence: Source lists specific firmware versions for numerous models.
---

## Overview
ECOVACS robot vacuums and lawnmowers are affected by a series of vulnerabilities that can allow unauthenticated attackers to gain control of devices, manipulate firmware, and access sensitive data. These include deterministic root passwords (CVE-2024-11147), static BLE encryption keys (CVE-2024-12078), command injection vulnerabilities (CVE-2024-52325), and flaws in how the devices and mobile application handle TLS certificate validation and PIN protection (CVE-2024-52327, CVE-2024-52329, CVE-2024-52330). Additionally, vulnerabilities allow the modification of audio warning files for camera activity (CVE-2024-52328) and the use of deterministic firmware encryption keys (CVE-2024-52331).

## Impact
Attackers can potentially achieve full device control, intercept or modify communication, and bypass security features like anti-theft PINs. Some vulnerabilities provide access to camera and microphone feeds. For several CVEs, remediation is currently unknown.

## Recommendation
- Audit and update all ECOVACS devices to the latest available firmware versions.
- Update the ECOVACS HOME mobile application to version 3.0.2 or later.
- Where firmware updates are available, prioritize immediate deployment to address identified command injection and TLS validation flaws.
- For products with unknown remediation status, restrict physical and Bluetooth access to the devices as a temporary mitigation.
