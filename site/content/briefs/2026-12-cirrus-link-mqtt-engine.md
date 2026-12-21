---
brief_id: brief-2026-12-10-cirrus-link-mqtt-engine
event_id: brief-2026-12-10-cirrus-link-mqtt-engine
revision: 2
activity_at: "2026-12-10T19:32:02Z"
revision_history:
  - revision: 2
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:d32fe5fb34425832580cae8bfbf7dc7bfaf3f71655bfab9f5094d39fc26ec64b
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Cirrus Link Solutions MQTT Engine: Arbitrary Code Execution and Denial of Service (CVE-2026-129747, CVE-2026-134908)'
slug: 2026-12-cirrus-link-mqtt-engine
description: The Cirrus Link MQTT Engine module for Inductive Automation Ignition contains two vulnerabilities that allow unauthenticated database access for arbitrary code execution and service disruption via hard-coded or empty credentials.
date: "2026-12-10T19:32:02Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Advisory verified against CISA ICS-26-344-01
tags:
  - ics
  - energy
  - vulnerability
vendors:
  - Cirrus Link Solutions
  - Inductive Automation
products:
  - Ignition
  - MQTT Engine module (3.4.6-3.4.12, < 4.0.37, < 5.0.5)
product_versions:
  - product: Ignition
    range: 8.1.x, 8.3.x
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An attacker who can reach the port can connect without credentials and run arbitrary SQL.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Because the account has administrator rights, the attacker can also run arbitrary Java code inside the Ignition Gateway process.
    confidence_band: high
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1498
    technique_name: Network Denial of Service
    evidence: An attacker who can reach the port can use it to shut the server down.
    confidence_band: high
cves:
  - id: CVE-2026-129747
    epss: 0.01013
    kev_status: "false"
  - id: CVE-2026-134908
    epss: 0.01175
    kev_status: "false"
references:
  - https://www.cisa.gov/news-events/ics-advisories/icsa-26-344-01
  - https://docs.cirrus-link.com/security
  - https://inductiveautomation.com/downloads/third-party-modules/8.1.55
  - https://inductiveautomation.com/downloads/third-party-modules/8.3.10
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Upgrade MQTT Engine module to 4.0.37 (Ignition 8.1.x) or 5.0.5 (Ignition 8.3.x)
      owner: IT Operations
      due: 48h
      evidence: Cirrus Link recommends users upgrade to 4.0.37 (Ignition 8.1) or 5.0.5 (Ignition 8.3).
    - action: Apply workarounds from CLS-SA-2026-002 for end-of-life versions 3.4.6-3.4.12
      owner: IT Operations
      due: 24h
      evidence: Cirrus Link recommends users upgrade to a supported version or apply the workarounds from CLS-SA-2026-002.
  hunt_leads:
    - lead: Investigate unauthorized connections to MQTT Engine database ports from non-gateway systems.
      technique_id: T1190
      data_needed:
        - Network flow data
        - Firewall logs for internal traffic segments
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An attacker who can reach the port can connect without credentials.
  mitigation_plan:
    - priority: immediate
      action: Ensure control system networks are isolated behind firewalls and not accessible from the internet.
      owner: IT Operations
      addresses: CVE-2026-129747, CVE-2026-134908
      evidence: CISA recommends users minimize network exposure for all control system devices and/or systems.
---

## Overview

The Cirrus Link MQTT Engine module for Inductive Automation Ignition contains two critical security vulnerabilities related to insecure database authentication. CVE-2026-129747 details an empty administrator password in the configuration file, allowing remote, unauthenticated access to run arbitrary SQL queries and execute arbitrary Java code with the privileges of the Ignition Gateway process. CVE-2026-134908 involves the use of a hard-coded management password in the embedded database server, allowing unauthorized users to shut down the service and cause a silent denial-of-service state for alarm persistence and store-and-forward services until a full gateway restart occurs.

## Impact

Successful exploitation could result in full compromise of the Ignition Gateway process via arbitrary Java code execution (CVE-2026-129747) or persistent operational disruption due to a forced database service shutdown (CVE-2026-134908).

## Recommendation

- Update the MQTT Engine module to version 4.0.37 for Ignition 8.1.x or 5.0.5 for Ignition 8.3.x immediately.
- For users of end-of-life versions 3.4.6 through 3.4.12, upgrade to a supported version or apply the specific workarounds documented in Cirrus Link Solutions advisory CLS-SA-2026-002.
- Minimize network exposure of control system devices by isolating them behind firewalls and restricting internet access.
