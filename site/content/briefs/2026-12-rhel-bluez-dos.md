---
brief_id: brief-2026-12-09-rhel-bluez-dos
event_id: brief-2026-12-09-rhel-bluez-dos
revision: 1
activity_at: "2026-12-09T16:00:10Z"
title: Red Hat Enterprise Linux BlueZ Denial of Service
slug: 2026-12-rhel-bluez-dos
description: A vulnerability in the BlueZ component of Red Hat Enterprise Linux allows a remote, anonymous attacker to perform a denial of service attack.
date: "2026-12-09T16:00:10Z"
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
vendors:
  - Red Hat
products:
  - BlueZ
  - Red Hat Enterprise Linux
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1498
    technique_name: Network Denial of Service
    evidence: Ein entfernter, anonymer Angreifer kann eine Schwachstelle in Red Hat Enterprise Linux in BlueZ ausnutzen, um einen Denial of Service Angriff durchzuführen.
    confidence_band: high
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2022-1836
action_plan:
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
---

## Overview
A vulnerability has been identified in the BlueZ component within Red Hat Enterprise Linux. This flaw allows a remote, anonymous attacker to perform a denial of service attack.

## Impact
Successful exploitation results in a denial of service.

## Recommendation
Refer to the official security advisory for Red Hat Enterprise Linux for available remediation.
