---
brief_id: brief-2026-10-ahsay-cbs-rce
event_id: brief-2026-10-ahsay-cbs-rce
revision: 13
activity_at: "2026-11-19T16:15:02Z"
revision_history:
  - revision: 2
    at: "2026-10-23T09:22:30Z"
    checksum: sha256:00eed54739bac0b9df71694f998416e941aef281ba9944fa04b33b9177ce48bd
    summary: new product
    changed_fields:
      - cpes
      - cves
      - lastmod
      - priority_score
      - priority_signals
      - references
      - updates
    source_urls:
      - https://pwn.watch/i/ahsay-ahsaycbs-cve-2026-105134
  - revision: 3
    at: "2026-10-23T11:27:22Z"
    checksum: sha256:bf5582148055f9e0fb2f1f41f9af9f69f4d1b0a5ef6b3da9b155701f3e2b0323
    summary: new product
    changed_fields:
      - lastmod
      - updates
    source_urls:
      - https://pwn.watch/i/ahsay-ahsaycbs-cve-2026-105134
  - revision: 4
    at: "2026-10-23T14:34:49Z"
    checksum: sha256:e236bc11c3454686cb8c087402c713f1bbbf82f243e8b65f083c63ed71392555
    summary: new product
    changed_fields:
      - cves
      - lastmod
      - updates
    source_urls:
      - https://pwn.watch/i/ahsay-ahsaycbs-cve-2026-105134
  - revision: 5
    at: "2026-10-23T15:41:17Z"
    checksum: sha256:74b370ffecfb2af938a7f651ae7777633908be493528df971c76251c1021d91a
    summary: new product
    changed_fields:
      - lastmod
      - updates
    source_urls:
      - https://pwn.watch/i/ahsay-ahsaycbs-cve-2026-105134
  - revision: 6
    at: "2026-10-23T16:39:11Z"
    checksum: sha256:18eaaf3e06c80d68c1181245ae249ac3daf35b63d07e4daef30754dbdbdabf1d
    summary: new product
    changed_fields:
      - lastmod
      - updates
    source_urls:
      - https://pwn.watch/i/ahsay-ahsaycbs-cve-2026-105134
  - revision: 7
    at: "2026-10-23T17:44:45Z"
    checksum: sha256:a9a568ae260b03e96f32020ff593a0092af5ea2881ad4f29d165655e1a62e271
    summary: new product
    changed_fields:
      - lastmod
      - updates
    source_urls:
      - https://pwn.watch/i/ahsay-ahsaycbs-cve-2026-105134
  - revision: 8
    at: "2026-10-23T18:44:10Z"
    checksum: sha256:4c45048f027ca6190e076770f4d9e3583d6a5c4f41bf9003e6c09e317f0e8f26
    summary: new product
    changed_fields:
      - lastmod
      - updates
    source_urls:
      - https://pwn.watch/i/ahsay-ahsaycbs-cve-2026-105134
  - revision: 9
    at: "2026-10-23T19:49:32Z"
    checksum: sha256:411d2c5946dd8daae07a5c1d49b28236a474ca9087241518f7c677b1bc194d05
    summary: new product
    changed_fields:
      - lastmod
      - updates
    source_urls:
      - https://pwn.watch/i/ahsay-ahsaycbs-cve-2026-105134
  - revision: 10
    at: "2026-10-23T22:03:17Z"
    checksum: sha256:5eeefe72a7589a3421f2335bccd930ecdc2a82f7ddd5b6d6507df178b7e9322f
    summary: new product
    changed_fields:
      - lastmod
      - updates
    source_urls:
      - https://pwn.watch/i/ahsay-ahsaycbs-cve-2026-105134
  - revision: 11
    at: "2026-11-09T16:14:02Z"
    checksum: sha256:674bc34431b9638e066a070a26ff5332ff52db183eb3cb9095d146150e4e36a4
    summary: exploited:true
    changed_fields:
      - affected_products
      - claim_state
      - cves
      - exploitation_evidence
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - updates
    source_urls:
      - https://www.huntress.com/blog/ahsaycbs-webshells
  - revision: 12
    at: "2026-11-19T16:15:02Z"
    checksum: sha256:3a66435d70df52614322ba53e0f60cf1ac36327f5df6a8590f59a31e8630a6e7
    summary: KEV CVE-2026-105134; KEV CVE-2026-105133
    changed_fields:
      - claim_state
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 13
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:da57084c5f7a71781d6de2ec3e7faf028504346055d5a916641af867dec03780
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Unauthenticated Remote Code Execution in Ahsay AhsayCBS
slug: 2026-10-ahsay-cbs-rce
description: Ahsay AhsayCBS up to version 10.3.2 is vulnerable to unauthenticated remote OS command injection via the /rps/api/json/UpdateReceivers.do endpoint, enabling full system compromise.
date: "2026-10-04T09:01:29Z"
lastmod: "2026-11-19T16:14:17Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.huntress.com/blog/ahsaycbs-webshells
  observed_at: "2026-11-09T14:00:00Z"
  confidence: medium
source_assessment:
  reliability: A
  credibility: "5"
  rating: A5
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Needs environment validation in lab
cpes:
  - cpe:2.3:a:ahsay:ahsaycbs:*:*:*:*:*:*:*:*
  - cpe:2.3:a:ahsay:cloud_backup_suite:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=01552F8F-EE68-5958-8B08-C7BF7F992387&utm_source=rss&utm_medium=rss
tags:
  - vulnerability
  - authentication-bypass
  - remote-access
vendors:
  - Ahsay
  - Ahsay Systems
products:
  - AhsayCBS
product_versions:
  - product: AhsayCBS
    range: < 10.3.4
  - product: AhsayCBS
    range: < 10.3.4.45
  - product: AhsayCBS
    range: < 9.15.2.70
  - product: AhsayCBS
    range: <= 10.3.2
  - product: AhsayCBS
    range: <= 10.3.4
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: This vulnerability affects unknown code of the file /rps/api/json/UpdateReceivers.do of the component Replication Receiver. It is possible to launch the attack remotely.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1203
    technique_name: Exploitation for Client Execution
    evidence: Executing a manipulation of the argument random can lead to os command injection.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1550
    technique_name: Use Alternate Authentication Material
    evidence: Performing a manipulation of the argument random results in improper authentication.
    confidence_band: high
cves:
  - id: CVE-2026-105134
    cvss: 10
    epss: 0.88124
    kev: true
    kev_status: "true"
  - id: CVE-2026-105133
    cvss: 7.3
    epss: 0.84478
    kev: true
    kev_status: "true"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-105134
  - https://nvd.nist.gov/vuln/detail/CVE-2026-105133
  - https://sploitus.com/exploit?id=01552F8F-EE68-5958-8B08-C7BF7F992387&utm_source=rss&utm_medium=rss
  - https://www.securityweek.com/unpatched-ahsaycbs-vulnerabilities-exploited-in-the-wild/
  - https://pwn.watch/i/ahsay-ahsaycbs-cve-2026-105134
  - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - https://www.huntress.com/blog/ahsaycbs-webshells
rules:
  - title: Detects CVE-2026-105134 Exploitation - Unauthenticated RCE via /rps/api/json/UpdateReceivers.do
    description: Detects exploitation attempts against CVE-2026-105134 by identifying suspicious command injection patterns in the 'random' parameter of the UpdateReceivers.do endpoint.
    platform: sigma
    severity: critical
    tactics:
      - execution
      - initial_access
    techniques:
      - T1190
    data_sources:
      - webserver
rules_count: 1
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Upgrade AhsayCBS to 10.3.4
      owner: IT Operations
      due: 24h
      evidence: Upgrading to version 10.3.4 is able to resolve this issue.
  mitigation_plan:
    - priority: immediate
      action: Patch AhsayCBS to 10.3.4
      owner: IT Operations
      addresses: CVE-2026-105134
      evidence: Upgrading to version 10.3.4 is able to resolve this issue.
updates:
  - at: "2026-10-23T18:43:28Z"
    level: L1
    summary: new product
    sources:
      - pwn-watch
    source_urls:
      - https://pwn.watch/i/ahsay-ahsaycbs-cve-2026-105134
  - at: "2026-10-23T19:48:54Z"
    level: L1
    summary: new product
    sources:
      - pwn-watch
    source_urls:
      - https://pwn.watch/i/ahsay-ahsaycbs-cve-2026-105134
  - at: "2026-10-23T22:02:37Z"
    level: L1
    summary: new product
    sources:
      - pwn-watch
    source_urls:
      - https://pwn.watch/i/ahsay-ahsaycbs-cve-2026-105134
  - at: "2026-11-09T16:12:02Z"
    level: L3
    summary: exploited:true
    sources:
      - huntress
    source_urls:
      - https://www.huntress.com/blog/ahsaycbs-webshells
  - at: "2026-11-19T16:14:17Z"
    level: L3
    summary: KEV CVE-2026-105134; KEV CVE-2026-105133
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

Ahsay AhsayCBS, a backup software solution, contains a critical security vulnerability (CVE-2026-105134) in the Replication Receiver component. The flaw exists within the /rps/api/json/UpdateReceivers.do endpoint, where the 'random' argument is processed in an insecure manner. An unauthenticated remote attacker can inject arbitrary OS commands by manipulating this argument, leading to complete unauthorized access and execution of code with the privileges of the AhsayCBS application. With a CVSS base score of 10.0, this vulnerability poses a severe risk to organizations using the affected software. Publicly available exploit code has been reported, significantly increasing the likelihood of exploitation. Administrators must upgrade to version 10.3.4 immediately to remediate the vulnerability.

## Impact

Successful exploitation of this vulnerability allows an unauthenticated remote attacker to execute arbitrary system commands, leading to full server compromise, data exfiltration, or deployment of additional malicious payloads such as ransomware. The impact is critical, affecting any environment where AhsayCBS is exposed to the network.

## Recommendation

- Upgrade all instances of AhsayCBS to version 10.3.4 or later immediately.
- Apply the rules below to identify exploitation attempts targeting the identified API endpoint.
- Restrict network access to the AhsayCBS management interface to trusted IP addresses only, especially for the Replication Receiver component.
