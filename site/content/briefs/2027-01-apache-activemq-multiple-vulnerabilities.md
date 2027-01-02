---
brief_id: brief-2027-01-02-apache-activemq-multiple-vulnerabilities
event_id: brief-2027-01-02-apache-activemq-multiple-vulnerabilities
revision: 2
activity_at: "2027-01-02T17:07:12Z"
revision_history:
  - revision: 2
    at: "2027-01-02T18:44:04Z"
    checksum: sha256:0b9c098ee3d92b5530e27670458de07264f3811509e1edd60b7fc034f760329b
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Apache ActiveMQ: Multiple Vulnerabilities (CVE-2026-111821, CVE-2026-142467, CVE-2026-147401, CVE-2026-148904, CVE-2026-148953, CVE-2026-148989, CVE-2026-149112, CVE-2026-149118, CVE-2026-149146, CVE-2026-151796, CVE-2026-151800, CVE-2026-151882, CVE-2026-153094, CVE-2026-154290, CVE-2026-154292, CVE-2026-154346, CVE-2026-155805, CVE-2026-158212)'
slug: 2027-01-apache-activemq-multiple-vulnerabilities
description: Seventeen vulnerabilities affecting Apache ActiveMQ Classic and related subprojects involve remote code execution, deserialization allowlist bypasses, authentication and authorization flaws, and denial-of-service vectors.
date: "2027-01-02T17:07:12Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Checked against oss-security mailing list and CVE metadata records.
tags:
  - apache
  - activemq
  - rce
  - denial-of-service
  - deserialization
  - authentication-bypass
  - authorization-bypass
vendors:
  - Apache Software Foundation
products:
  - Apache ActiveMQ (< 5.19.13, 6.0.0 through 6.4.0)
  - Apache ActiveMQ All (< 5.19.13, 6.0.0 through 6.4.0)
  - Apache ActiveMQ Broker (< 5.19.13, 6.0.0 through 6.4.0)
  - Apache ActiveMQ Client (< 5.19.13, 6.0.0 through 6.4.0)
  - Apache ActiveMQ HTTP (5.14.0 through 5.19.12, 6.0.0 through 6.4.0)
  - Apache ActiveMQ JAAS (< 5.19.13, 6.0.0 through 6.4.0)
  - Apache ActiveMQ KahaDB (< 5.19.13, 6.0.0 through 6.4.0)
  - Apache ActiveMQ OpenWire Legacy (< 5.19.13, 6.0.0 through 6.4.0)
  - Apache ActiveMQ OSGi (5.14.0 through 5.19.12, 6.0.0 through 6.4.0)
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: A remote, unauthenticated attacker with access to an enabled WebSocket (WS or WSS) connector can submit a crafted HTTP upgrade request that causes the broker to invoke unintended transport factories and load attacker-controlled broker configuration.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1078
    technique_name: Valid Accounts
    evidence: Apache ActiveMQ may accept unauthenticated clients when a broker uses LDAPLoginModule or EncryptableLDAPLoginModule with a missing or empty userSearchMatching setting.
    confidence_band: high
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: A remote client with permission to create durable topic subscriptions to cause a broker-wide denial of service.
    confidence_band: high
cves:
  - id: CVE-2026-111821
    kev_status: "false"
  - id: CVE-2026-142467
    epss: 0.00693
    kev_status: "false"
  - id: CVE-2026-147401
    epss: 0.00717
    kev_status: "false"
  - id: CVE-2026-148904
    kev_status: "false"
  - id: CVE-2026-148953
    kev_status: "false"
  - id: CVE-2026-148989
    epss: 0.00536
    kev_status: "false"
  - id: CVE-2026-149112
    epss: 0.00708
    kev_status: "false"
  - id: CVE-2026-149118
    epss: 0.29311
    kev_status: "false"
  - id: CVE-2026-149146
    epss: 0.00522
    kev_status: "false"
  - id: CVE-2026-151796
    epss: 0.00757
    kev_status: "false"
  - id: CVE-2026-151800
    kev_status: "false"
  - id: CVE-2026-151882
    kev_status: "false"
  - id: CVE-2026-153094
    kev_status: "false"
  - id: CVE-2026-154290
    epss: 0.00754
    kev_status: "false"
  - id: CVE-2026-154292
    epss: 0.00428
    kev_status: "false"
  - id: CVE-2026-154346
    kev_status: "false"
  - id: CVE-2026-155805
    kev_status: "false"
  - id: CVE-2026-158212
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1374
  - https://activemq.apache.org/
  - https://www.cve.org/CVERecord?id=CVE-2026-111821
  - https://www.cve.org/CVERecord?id=CVE-2026-142467
  - https://www.cve.org/CVERecord?id=CVE-2026-147401
  - https://www.cve.org/CVERecord?id=CVE-2026-148904
  - https://www.cve.org/CVERecord?id=CVE-2026-148953
  - https://www.cve.org/CVERecord?id=CVE-2026-148989
  - https://www.cve.org/CVERecord?id=CVE-2026-149112
  - https://www.cve.org/CVERecord?id=CVE-2026-149118
  - https://www.cve.org/CVERecord?id=CVE-2026-149146
  - https://www.cve.org/CVERecord?id=CVE-2026-151796
  - https://www.cve.org/CVERecord?id=CVE-2026-151800
  - https://www.cve.org/CVERecord?id=CVE-2026-151882
  - https://www.cve.org/CVERecord?id=CVE-2026-153094
  - https://www.cve.org/CVERecord?id=CVE-2026-154290
  - https://www.cve.org/CVERecord?id=CVE-2026-154292
  - https://www.cve.org/CVERecord?id=CVE-2026-154346
  - https://www.cve.org/CVERecord?id=CVE-2026-155805
  - https://www.cve.org/CVERecord?id=CVE-2026-158212
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Upgrade Apache ActiveMQ to version 5.19.13 or 6.4.1 across all affected broker and client deployments.
      owner: IT Operations
      due: 24h
      evidence: Users are recommended to upgrade to version 5.19.13 or 6.4.1, which fixes the issue.
  hunt_leads:
    - lead: Monitor Apache ActiveMQ broker logs and network traffic for crafted HTTP upgrade requests targeting enabled WebSocket (WS or WSS) connectors that invoke unintended transport factories and load attacker-controlled broker configuration.
      technique_id: T1190
      data_needed:
        - Apache ActiveMQ broker access logs
        - Application error logs
        - Network traffic logs for WebSocket upgrade requests
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A remote, unauthenticated attacker with access to an enabled WebSocket (WS or WSS) connector can submit a crafted HTTP upgrade request that causes the broker to invoke unintended transport factories and load attacker-controlled broker configuration.
    - lead: Review ActiveMQ authentication and JAAS login logs for unexpected unauthenticated client acceptances or authentication bypass events when using LDAPLoginModule or EncryptableLDAPLoginModule with missing or empty userSearchMatching settings.
      technique_id: T1078
      data_needed:
        - ActiveMQ JAAS authentication logs
        - LDAP login module debug logs
        - Broker connection audit logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Apache ActiveMQ may accept unauthenticated clients when a broker uses LDAPLoginModule or EncryptableLDAPLoginModule with a missing or empty userSearchMatching setting.
    - lead: Hunt for broker stability anomalies, I/O exceptions, and unexpected broker shutdowns resulting from remote clients submitting multibyte durable subscription identifiers that exceed the 65,535-byte persistence format limit.
      technique_id: T1499
      data_needed:
        - ActiveMQ broker application logs
        - System error logs
        - KahaDB persistence store logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A remote client with permission to create durable topic subscriptions to cause a broker-wide denial of service. The broker checks the combined client ID and subscription name by Java string length rather than modified UTF-8 encoded byte length. Multibyte identifiers can therefore pass validation while exceeding the persistence format's 65,535-byte limit. Attempting to persist such a subscription triggers an I/O exception that, under the default I/O error-handling configuration, shuts down the broker.
  mitigation_plan:
    - priority: immediate
      action: Disable unused WebSocket connectors and enable WildcardAuthorizationPlugin.
      owner: IT Operations
      addresses: CVE-2026-149118, CVE-2026-149146
      evidence: A WS or WSS connector must be enabled and reachable to be exploitable; WebSocket transport is disabled by default in the standard broker configuration.
  gaps:
    - Inventory of deployed ActiveMQ versions and active transport connectors across the environment.
---

## Overview

A security advisory published on the oss-security mailing list details 17 vulnerabilities affecting Apache ActiveMQ Classic and related subprojects, including ActiveMQ Broker, Client, HTTP, JAAS, KahaDB, OSGi, and OpenWire Legacy. The flaws include unauthenticated remote code execution via WebSocket subprotocol handling (CVE-2026-149118), deserialization allowlist bypasses via dynamic proxy interfaces (CVE-2026-148953), LDAP authentication bypasses (CVE-2026-149112), TLS client authentication bypasses (CVE-2026-148989, CVE-2026-154292), numerous authorization flaws in wildcard and composite destinations (CVE-2026-149146, CVE-2026-153094, CVE-2026-154346, CVE-2026-155805), denial-of-service conditions via KahaDB subscription identifier limits and OpenWire recursion (CVE-2026-111821, CVE-2026-142467, CVE-2026-147401), and transaction management issues (CVE-2026-151796, CVE-2026-151800, CVE-2026-151882, CVE-2026-154290, CVE-2026-158212).

## Impact

Stated impacts range from denial of service and memory exhaustion to unauthorized message disclosure, subscription manipulation, and arbitrary code execution with the privileges of the broker process via CVE-2026-149118.

## Recommendation

- Upgrade Apache ActiveMQ installations and affected subprojects to version 5.19.13 or 6.4.1 (or specific branch fixes as noted in vendor advisories) to address CVE-2026-111821, CVE-2026-142467, CVE-2026-147401, CVE-2026-148904, CVE-2026-148953, CVE-2026-148989, CVE-2026-149112, CVE-2026-149118, CVE-2026-149146, CVE-2026-151796, CVE-2026-151800, CVE-2026-151882, CVE-2026-153094, CVE-2026-154290, CVE-2026-154292, CVE-2026-154346, CVE-2026-155805, and CVE-2026-158212.
- Disable unused WebSocket (WS or WSS) connectors to mitigate CVE-2026-149118.
- Enable and configure the opt-in WildcardAuthorizationPlugin to mitigate CVE-2026-149146 where immediate upgrading is not possible.
