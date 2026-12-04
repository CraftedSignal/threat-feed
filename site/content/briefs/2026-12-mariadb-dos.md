---
brief_id: brief-2026-12-04-mariadb-dos
event_id: brief-2026-12-04-mariadb-dos
revision: 2
activity_at: "2026-12-04T16:39:06Z"
revision_history:
  - revision: 2
    at: "2026-12-04T16:39:06Z"
    checksum: sha256:26d53fab8353d7ca6efff5c09ad2cea4551c640112ad828da9e1b14189cd23bf
    summary: added CVE-2026-144663
    changed_fields:
      - affected_products
      - content
      - cpes
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - summary
      - title
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-144663
title: 'MariaDB Server: Stack-based buffer overflow in InnoDB storage engine (CVE-2026-144663)'
slug: 2026-12-mariadb-dos
description: MariaDB Server contains a stack-based buffer overflow in the wsrep_store_key_val_for_row function that can be triggered by authenticated users to crash the server or corrupt stack memory.
date: "2026-12-04T14:00:26Z"
lastmod: "2026-12-04T16:38:38Z"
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
  validation_status: Content matches BSI advisory details.
cpes:
  - cpe:2.3:a:mariadb:mariadb:*:*:*:*:*:*:*:*
vendors:
  - MariaDB
products:
  - MariaDB
  - MariaDB Server
product_versions:
  - product: MariaDB Server
    range: < 10.6.25
  - product: MariaDB Server
    range: '>= 10.7.0, < 10.11.16'
  - product: MariaDB Server
    range: '>= 11.0.0, < 11.4.10'
  - product: MariaDB Server
    range: '>= 11.5.0, < 11.8.6'
  - product: MariaDB Server
    range: '>= 12.0.0, < 12.2.2'
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Ein entfernter, authentisierter Angreifer kann mehrere Schwachstellen in MariaDB ausnutzen, um einen Denial of Service Angriff durchzuführen oder eine Speicherbeschädigung zu verursachen.
    confidence_band: high
cves:
  - id: CVE-2026-144663
    cvss: 7.5
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5003
  - https://nvd.nist.gov/vuln/detail/CVE-2026-144663
  - https://cveawg.mitre.org/api/cve/CVE-2026-144663
action_plan:
  priority: elevated
  owners:
    - IT Operations
  immediate_actions:
    - action: Inventory MariaDB database instances within the environment.
      owner: IT Operations
      due: 48h
      evidence: The advisory indicates vulnerabilities in MariaDB software.
  hunt_leads:
    - lead: Identify anomalous MariaDB service termination events or service restart cycles following successful authentication of remote users.
      technique_id: T1499
      data_needed:
        - MariaDB audit logs
        - System service management logs
        - Process exit codes
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, authentisierter Angreifer kann mehrere Schwachstellen in MariaDB ausnutzen, um einen Denial of Service Angriff durchzuführen oder eine Speicherbeschädigung zu verursachen.
  mitigation_plan:
    - priority: short_term
      action: Implement strict access control policies for all MariaDB instances to ensure only authorized entities can authenticate.
      owner: IT Operations
      addresses: Remote, authenticated attacker vector
      evidence: Exploitation requires authentication.
updates:
  - at: "2026-12-04T16:38:38Z"
    level: L2
    summary: added CVE-2026-144663
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-144663
---

## Overview
MariaDB Server contains a stack-based buffer overflow in the `wsrep_store_key_val_for_row()` function within `storage/innobase/handler/ha_innodb.cc`. The issue occurs when building Galera write-set certification keys with WSREP protocol version 2 or later. The function incorrectly advances the destination pointer, which may lead to an overflow of the 3500-byte key buffer on the stack of `ha_innobase::wsrep_append_keys()`.

## Attack Chain
Authenticated users capable of inserting or updating rows in an InnoDB table on a Galera cluster node can trigger this behavior if the table contains a key (primary, unique, foreign, or any key in a table without a primary key) with a long BLOB, TEXT, or GEOMETRY prefix that WSREP serializes. This allows an attacker to write approximately 3 KB of attacker-controlled data past the end of the buffer.

## Impact
Successful exploitation can result in a server crash or corruption of stack memory.

## Recommendation
Upgrade MariaDB Server to the following fixed versions:
- 10.6.25
- 10.11.16
- 11.4.10
- 11.8.6
- 12.2.2
