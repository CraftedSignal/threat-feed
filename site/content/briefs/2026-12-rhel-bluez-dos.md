---
brief_id: brief-2026-12-09-rhel-bluez-dos
event_id: brief-2026-12-09-rhel-bluez-dos
revision: 2
activity_at: "2026-12-15T11:13:20Z"
revision_history:
  - revision: 2
    at: "2026-12-15T11:13:20Z"
    checksum: sha256:890415c42fd7013f0c8517231eecff6b7fea27b9182380d53615ae3a91c4a7dd
    summary: added coverage for Red Hat Enterprise Linux +2 products
    changed_fields:
      - action_plan
      - affected_os
      - affected_products
      - lastmod
      - qa_status
      - references
      - severity
      - tags
      - ttps
      - updates
    source_urls:
      - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1735/
title: Red Hat Enterprise Linux BlueZ Denial of Service
slug: 2026-12-rhel-bluez-dos
description: A vulnerability in the BlueZ component of Red Hat Enterprise Linux allows a remote, anonymous attacker to perform a denial of service attack.
date: "2026-12-09T16:00:10Z"
lastmod: "2026-12-11T19:01:51Z"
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
  validation_status: Content verified against CERT-FR advisory.
tags:
  - vulnerability
  - linux
  - rhel
  - kernel
vendors:
  - Red Hat
products:
  - BlueZ
  - gdm
  - Red Hat CodeReady Linux Builder
  - Red Hat Enterprise Linux
  - Red Hat OpenShift Container Platform
affected_os:
  - RHEL 7
  - RHEL 8
  - RHEL 9
  - RHEL 10
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1498
    technique_name: Network Denial of Service
    evidence: Ein entfernter, anonymer Angreifer kann eine Schwachstelle in Red Hat Enterprise Linux in BlueZ ausnutzen, um einen Denial of Service Angriff durchzuführen.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Ein lokaler Angreifer kann eine Schwachstelle in Red Hat Enterprise Linux ausnutzen, um Administratorrechte zu erlangen und die vollständige administrative Kontrolle über das System zu erlangen.
    confidence_band: high
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2022-1836
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5196
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1735/
  - https://access.redhat.com/errata/RHSA-2026:108700
  - https://access.redhat.com/errata/RHSA-2026:108721
  - https://access.redhat.com/errata/RHSA-2026:109148
  - https://access.redhat.com/errata/RHSA-2026:109149
  - https://access.redhat.com/errata/RHSA-2026:109150
  - https://access.redhat.com/errata/RHSA-2026:109164
  - https://access.redhat.com/errata/RHSA-2026:109165
  - https://access.redhat.com/errata/RHSA-2026:109167
  - https://access.redhat.com/errata/RHSA-2026:109178
  - https://access.redhat.com/errata/RHSA-2026:109179
  - https://access.redhat.com/errata/RHSA-2026:109343
  - https://access.redhat.com/errata/RHSA-2026:110569
  - https://access.redhat.com/errata/RHSA-2026:111239
  - https://access.redhat.com/errata/RHSA-2026:111445
  - https://access.redhat.com/errata/RHSA-2026:111663
  - https://access.redhat.com/errata/RHSA-2026:106666
  - https://access.redhat.com/errata/RHSA-2026:112665
action_plan:
  owners:
    - IT Operations
  hunt_leads:
    - lead: Identify anomalous spikes or malformed packets directed at the Bluetooth service (bluetoothd) that result in service termination or crashes on Red Hat Enterprise Linux systems.
      technique_id: T1498
      data_needed:
        - Systemd journal logs
        - Auditd service logs
        - Network traffic logs (specifically Bluetooth L2CAP/HCI layers)
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, anonymer Angreifer kann eine Schwachstelle in Red Hat Enterprise Linux in BlueZ ausnutzen, um einen Denial of Service Angriff durchzuführen.
  mitigation_plan:
    - priority: immediate
      action: Review individual RHSA references provided in the advisory and deploy relevant kernel updates.
      owner: IT Operations
      addresses: Multiple kernel vulnerabilities
      evidence: Se référer au bulletin de sécurité de l'éditeur pour l'obtention des correctifs
updates:
  - at: "2026-12-11T13:48:04Z"
    level: L1
    summary: new product
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5196
  - at: "2026-12-11T19:01:51Z"
    level: L2
    summary: added coverage for Red Hat Enterprise Linux +2 products
    sources:
      - anssi
    source_urls:
      - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1735/
---

## Overview
A vulnerability has been identified in the BlueZ component within Red Hat Enterprise Linux. This flaw allows a remote, anonymous attacker to perform a denial of service attack.

## Impact
Successful exploitation results in a denial of service.

## Recommendation
Refer to the official security advisory for Red Hat Enterprise Linux for available remediation.
