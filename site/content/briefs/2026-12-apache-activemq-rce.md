---
brief_id: brief-2026-12-28-apache-activemq-rce
event_id: brief-2026-12-28-apache-activemq-rce
revision: 4
activity_at: "2026-12-28T05:22:06Z"
revision_history:
  - revision: 2
    at: "2026-12-28T15:50:18Z"
    checksum: sha256:ae1452b0e1d176699ab396dbfbb329cbc68c3c897191151b068d543235b39f66
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 3
    at: "2026-12-31T12:53:03Z"
    checksum: sha256:7c36db2a44624b1713dd95a753dd830bda969159cdf1cf2dc740b2d1f17af560
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2027-01-02T18:44:04Z"
    checksum: sha256:6f5e2bd5159f4dbc85910d7e24c89dff490ef30ec0dabcc47363e087eebcf82b
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Apache ActiveMQ and Airflow Providers: Multiple Vulnerabilities'
slug: 2026-12-apache-activemq-rce
description: Separate Apache advisories address critical and important ActiveMQ vulnerabilities and moderate Airflow provider flaws, with CVE-specific version scopes and remediation requirements.
date: "2026-12-28T05:22:06Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
tags:
  - vulnerability
  - apache
  - activemq
  - airflow
  - rce
vendors:
  - Apache Software Foundation
products:
  - Apache ActiveMQ
  - Apache ActiveMQ All
  - Apache ActiveMQ Broker
  - Apache ActiveMQ HTTP
  - Apache ActiveMQ OSGi
  - Apache Airflow Apache Kafka provider
  - Apache Airflow Keycloak provider
product_versions:
  - product: Apache ActiveMQ
    range: < 5.19.13
  - product: Apache ActiveMQ
    range: '>= 6.0.0, < 6.4.1'
  - product: Apache ActiveMQ All
    range: < 5.19.13
  - product: Apache ActiveMQ All
    range: '>= 6.0.0, < 6.4.1'
  - product: Apache ActiveMQ Broker
    range: < 5.19.13
  - product: Apache ActiveMQ Broker
    range: '>= 6.0.0, < 6.4.1'
  - product: Apache ActiveMQ HTTP
    range: '>= 5.14.0, < 5.19.13'
  - product: Apache ActiveMQ HTTP
    range: '>= 6.0.0, < 6.4.1'
  - product: Apache ActiveMQ OSGi
    range: '>= 5.14.0, < 5.19.13'
  - product: Apache ActiveMQ OSGi
    range: '>= 6.0.0, < 6.4.1'
  - product: Apache Airflow Apache Kafka provider
    range: '>= 1.8.0, < 3.2.0'
  - product: Apache Airflow Keycloak provider
    range: '>= 0.7.2, < 0.15.0'
cve_verification:
  CVE-2026-137445:
    status: verified
    source: nvd
    checked_at: 2026-12-28T05:22:00.893041726Z
  CVE-2026-146890:
    status: verified
    source: nvd
    checked_at: 2026-12-28T05:22:01.491925901Z
  CVE-2026-149118:
    status: verified
    source: nvd
    checked_at: 2026-12-28T05:22:01.747968049Z
  CVE-2026-149146:
    status: verified
    source: nvd
    checked_at: 2026-12-28T05:22:01.944924817Z
cves:
  - id: CVE-2026-137445
    epss: 0.00227
    kev_status: "false"
  - id: CVE-2026-146890
    epss: 0.00283
    kev_status: "false"
  - id: CVE-2026-149118
    epss: 0.29311
    kev_status: "false"
  - id: CVE-2026-149146
    epss: 0.00522
    kev_status: "false"
references:
  - https://cveawg.mitre.org/api/cve/CVE-2026-137445
  - https://cveawg.mitre.org/api/cve/CVE-2026-146890
  - https://cveawg.mitre.org/api/cve/CVE-2026-149118
  - https://cveawg.mitre.org/api/cve/CVE-2026-149146
  - https://thehackernews.com/2026/12/critical-apache-activemq-flaw-allows.html
  - https://lists.apache.org/thread/mn54gd3k5b0t6hhnvj2v82wb336zl3kb
  - https://lists.apache.org/thread/woy68wcrr464k369jpv8byy2to4z37br
  - https://lists.apache.org/thread.html/6lfpmrkq32xy9k93md6k12jyjo7fnltq
  - https://lists.apache.org/thread.html/tk177lc5cwg8cd8551fgrcsw9yngwq6l
---

## Overview
Apache has published separate advisories for ActiveMQ Classic and two Airflow providers. The issues have different affected versions, prerequisites and remediation steps.

- **CVE-2026-149118 (Apache: critical):** Insufficient restriction of transport-factory selection during WebSocket subprotocol negotiation may allow an unauthenticated remote attacker to execute code with the broker process's privileges. An enabled and reachable WS or WSS connector is required; WebSocket transport is disabled by default in the standard broker configuration. Broker authentication and authorization do not protect this pre-authentication processing path.
- **CVE-2026-149146 (Apache: important):** An authenticated subscriber may receive messages from topics it cannot read when a newly created topic is attached to a wildcard durable subscription or an existing wildcard durable subscription is reactivated.
- **CVE-2026-137445 (Apache: moderate):** Default Keycloak permissions can give the Viewer role access to audit logs, Variable values and Connection details. The affected configuration uses single-team mode, permissions provisioned with the provider's CLI, and the AFFIRMATIVE decision strategy; the default read permission also applies to the User and Op roles.
- **CVE-2026-146890 (Apache: moderate):** A user allowed to edit a Kafka connection can cause the hook to send the Google OAuth access token from google_cloud_default to an untrusted broker, despite not having permission to read that Google connection. This requires SASL_SSL with OAUTHBEARER. The token can be used against Google Cloud APIs with the service account's permissions until it expires.

## Applicability
- **CVE-2026-149118:** The 5.x affected range begins at 5.14.0 and ends before 5.19.13; the 6.x range begins at 6.0.0 and ends before 6.4.1. The Apache record identifies ActiveMQ HTTP, OSGi, All and the main distribution; its description also names the broker.
- **CVE-2026-149146:** ActiveMQ Broker, All and the main distribution are affected before 5.19.13, and from 6.0.0 before 6.4.1. The record does not impose the 5.14.0 lower bound used for CVE-2026-149118.
- **CVE-2026-137445:** Apache Airflow Keycloak provider versions from 0.7.2 before 0.15.0, with the configuration prerequisites above.
- **CVE-2026-146890:** Apache Airflow Apache Kafka provider versions from 1.8.0 before 3.2.0, with the connection permissions and authentication settings above.

The affected-products list aggregates these separate CVEs. In particular, its broad pre-5.19.13 scope for ActiveMQ All and the main distribution comes from CVE-2026-149146; it does not extend CVE-2026-149118 below 5.14.0.

## Impact
- CVE-2026-149118: possible unauthenticated code execution with broker privileges when the required WebSocket connector is enabled and reachable.
- CVE-2026-149146: unauthorized topic-message access by authenticated subscribers.
- CVE-2026-137445: disclosure of audit records and sensitive Airflow configuration to affected roles.
- CVE-2026-146890: disclosure and possible misuse of a Google OAuth access token with the service account's permissions until expiry.

## Recommendation
- Upgrade the applicable ActiveMQ branch to 5.19.13 or 6.4.1. For CVE-2026-149146, those releases add the read-permission check when attaching subscriptions to newly created topics. Mitigating reactivation of existing wildcard durable subscriptions also requires enabling and configuring the opt-in WildcardAuthorizationPlugin; an upgrade does not enable it automatically. Deny wildcard topic subscriptions where unnecessary. Where needed, allow only patterns whose role can read every matching topic, including topics created later.
- Upgrade the Apache Airflow Keycloak provider to 0.15.0 or later, then re-run `airflow keycloak-auth-manager create-permissions` so existing realms receive the narrowed permissions.
- Upgrade the Apache Airflow Apache Kafka provider to 3.2.0 or later.
