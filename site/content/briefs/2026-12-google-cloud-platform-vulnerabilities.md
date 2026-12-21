---
brief_id: brief-2026-12-17-google-cloud-platform-vulnerabilities
event_id: brief-2026-12-17-google-cloud-platform-vulnerabilities
revision: 2
activity_at: "2026-12-21T22:11:37Z"
revision_history:
  - revision: 2
    at: "2026-12-21T22:11:37Z"
    checksum: sha256:25e983097aa4a85780ee32c560e28e7f69dfdd5fab9c2fa92ee4a44c58e79d04
    summary: severity → critical; poc_available; added CVE-2026-85269
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cves
      - has_poc
      - lastmod
      - poc_references
      - qa_status
      - references
      - severity
      - summary
      - title
      - ttps
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=CVE-2026-85269&utm_source=rss&utm_medium=rss
title: 'Google Cloud Dataproc: Deserialization remote code execution (CVE-2026-85269)'
slug: 2026-12-google-cloud-platform-vulnerabilities
description: A critical remote code execution vulnerability in the Thrift metastore expression processing component of Google Cloud Dataproc allows unauthenticated attackers to execute arbitrary code via crafted serialized partition filter expressions.
date: "2026-12-17T15:38:23Z"
lastmod: "2026-12-21T22:10:05Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
qa_status:
  verdict: pass
  validation_status: Affected versions and remediation provided by primary vendor source.
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=CVE-2026-85269&utm_source=rss&utm_medium=rss
vendors:
  - Google
products:
  - Dataproc Metastore
  - Google Cloud Platform
  - Managed Service for Apache Spark (Cloud Dataproc)
product_versions:
  - product: Dataproc Metastore
    range: < 2026-11-26
  - product: Managed Service for Apache Spark (Cloud Dataproc)
    range: < 2.3.42
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Ein entfernter, authentisierter Angreifer kann mehrere Schwachstellen in Google Cloud Platform ausnutzen, um Sicherheitsvorkehrungen zu umgehen und seine Privilegien zu erhöhen.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An unauthenticated attacker with network access to the Thrift endpoint to execute arbitrary code using a crafted serialized partition filter expression.
    confidence_band: high
cves:
  - id: CVE-2026-85269
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5371
  - https://cveawg.mitre.org/api/cve/CVE-2026-85269
  - https://docs.cloud.google.com/dataproc-metastore/docs/release-notes#December_19_2026
  - https://sploitus.com/exploit?id=CVE-2026-85269
  - https://sploitus.com/exploit?id=CVE-2026-85269&utm_source=rss&utm_medium=rss
action_plan:
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Upgrade Cloud Dataproc 2.3 clusters to image version 2.3.42 or later.
      owner: IT Operations
      due: 24h
      evidence: Fixed release 2.3.42 (affected >= 2.3.0, < 2.3.42)
    - action: Identify and deprecate use of public gcr.io/cloud-metastore-public/hive-metastore/* container images.
      owner: IT Operations
      due: 48h
      evidence: Public gcr.io/cloud-metastore-public/hive-metastore/* container images have been deprecated and removed and should no longer be used.
  hunt_leads:
    - lead: Monitor GCP Cloud Audit Logs for anomalous privilege escalation attempts by authenticated users, specifically focusing on unexpected administrative API calls that deviate from established user behavior baselines.
      technique_id: T1068
      data_needed:
        - GCP Cloud Audit Logs (Admin Activity Logs)
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, authentisierter Angreifer kann mehrere Schwachstellen in Google Cloud Platform ausnutzen, um Sicherheitsvorkehrungen zu umgehen und seine Privilegien zu erhöhen.
    - lead: Monitor Thrift endpoint access logs for anomalous, large, or non-standard serialized object payloads in partition filter arguments.
      technique_id: T1190
      data_needed:
        - GCP Cloud Logging / Dataproc audit logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Execution is triggered via a crafted serialized partition filter expression sent to the Thrift endpoint.
  mitigation_plan:
    - priority: immediate
      action: Upgrade Dataproc clusters to image 2.3.42 or later.
      owner: IT Operations
      addresses: CVE-2026-85269
      evidence: Fixed release 2.3.42
updates:
  - at: "2026-12-21T22:10:05Z"
    level: L3
    summary: severity → critical; poc_available; added CVE-2026-85269
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=CVE-2026-85269&utm_source=rss&utm_medium=rss
---

## Overview
A deserialization of untrusted data vulnerability exists in the Thrift metastore expression processing component within Google Cloud Dataproc Metastore and Cloud Dataproc. An unauthenticated attacker with network access to the Thrift endpoint can exploit this vulnerability to achieve remote code execution by sending a crafted serialized partition filter expression. The vulnerability leverages Kryo deserialization to facilitate code execution.

## Impact
Successful exploitation allows an unauthenticated attacker to execute arbitrary code on affected Google Cloud Dataproc clusters, resulting in a critical (CVSS 9.3) risk to system confidentiality, integrity, and availability.

## Recommendation
- For managed Dataproc Metastore instances, Google states no customer action is required as the service was patched on 26 November 2026.
- For customers running Cloud Dataproc 2.3 clusters, upgrade to image version 2.3.42 or later (e.g., 2.3.42-debian12).
- Cease the use of deprecated public gcr.io/cloud-metastore-public/hive-metastore/* container images.
