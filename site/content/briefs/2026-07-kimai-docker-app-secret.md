---
brief_id: brief-2026-07-kimai-docker-app-secret
event_id: brief-2026-07-kimai-docker-app-secret
revision: 2
activity_at: "2026-12-08T08:37:55Z"
revision_history:
  - revision: 2
    at: "2026-12-08T08:37:55Z"
    checksum: sha256:1f68e24633c26b8a01ef7036e98ff225841593e957ea5042422e4909ee0b7bfc
    summary: added coverage for Kimai (<= 2.57.0)
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cpes
      - cves
      - exploitation_evidence
      - has_poc
      - iocs
      - lastmod
      - poc_references
      - priority
      - priority_score
      - priority_signals
      - qa_status
      - references
      - source_assessment
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=8D9837B5-FF03-5C59-9398-A0EBFD83CF42&utm_source=rss&utm_medium=rss
title: 'Kimai: Authentication bypass via insecure default APP_SECRET (CVE-2026-52824)'
slug: 2026-07-kimai-docker-app-secret
description: Kimai instances prior to version 2.58.0 using default Docker configurations are vulnerable to authentication bypass and account takeover due to a hardcoded APP_SECRET.
date: "2026-07-14T00:08:54Z"
lastmod: "2026-12-08T08:37:27Z"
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
qa_status:
  verdict: pass
  validation_status: All facts derived from verified primary advisory and CVE documentation.
cpes:
  - cpe:2.3:a:kimai:kimai:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=530E89E9-E25B-55F7-A1F8-E64A94274AEA&utm_source=rss&utm_medium=rss
  - https://sploitus.com/exploit?id=8D9837B5-FF03-5C59-9398-A0EBFD83CF42&utm_source=rss&utm_medium=rss
tags:
  - vulnerability
  - web-application
  - misconfiguration
  - account-takeover
  - docker
  - authentication-bypass
  - cve-2026-52824
vendors:
  - Kimai
products:
  - composer/kimai/kimai
  - Kimai
  - Kimai (Docker image)
product_versions:
  - product: composer/kimai/kimai
    range: <= 2.57.0
  - product: Kimai
    range: <= 2.57.0
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An unauthenticated attacker who can reach the Kimai URL can forge authentication tokens and log in as any user
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552
    technique_name: Unsecured Credentials
    subtechnique_id: T1552.001
    subtechnique_name: Credentials In Files
    evidence: The official Kimai Docker image ships with `APP_SECRET=change_this_to_something_unique` as the default environment variable.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1078
    technique_name: Valid Accounts
    subtechnique_id: T1078.003
    subtechnique_name: Local Accounts
    evidence: take over any account including super_admin.
    confidence_band: high
cves:
  - id: CVE-2026-52824
    kev_status: unknown
  - id: CVE-2026-49865
    kev_status: unknown
references:
  - https://github.com/advisories/GHSA-jr9p-4h4j-6c58
  - https://www.kimai.org/en/security/ghsa-jr9p-4h4j-6c58
  - https://sploitus.com/exploit?id=530E89E9-E25B-55F7-A1F8-E64A94274AEA&utm_source=rss&utm_medium=rss
  - https://nvd.nist.gov/vuln/detail/CVE-2026-52824
  - https://github.com/kimai/kimai/releases/tag/2.58.0
  - https://sploitus.com/exploit?id=8D9837B5-FF03-5C59-9398-A0EBFD83CF42&utm_source=rss&utm_medium=rss
iocs:
  - type: url
    value: https://sploitus.com/exploit?id=530E89E9-E25B-55F7-A1F8-E64A94274AEA
  - type: url
    value: https://github.com/cyeezy08/Kimai-CVE-2026-49865-POC.git
ioc_counts:
  url: 2
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Upgrade Kimai to version 2.58.0 or later on all instances.
      owner: IT Operations
      due: 24h
      evidence: Fixed in version 2.58.0.
  hunt_leads:
    - lead: Search for administrative access or login activity originating from unusual sources or associated with anomalous session tokens in application logs.
      technique_id: T1190
      data_needed:
        - Application access logs
        - Web server access logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Attackers leverage forged KIMAI_REMEMBER cookies to bypass authentication.
  mitigation_plan:
    - priority: immediate
      action: Manually set the APP_SECRET environment variable to a high-entropy, unique string if the instance cannot be immediately upgraded.
      owner: IT Operations
      addresses: CVE-2026-52824
      evidence: The vulnerability exists because Docker image sets APP_SECRET to a public default value.
updates:
  - at: "2026-07-30T07:19:18Z"
    level: L2
    summary: poc_available; added CVE-2026-49865 +1
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=530E89E9-E25B-55F7-A1F8-E64A94274AEA&utm_source=rss&utm_medium=rss
  - at: "2026-12-08T08:37:27Z"
    level: L1
    summary: added coverage for Kimai (<= 2.57.0)
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=8D9837B5-FF03-5C59-9398-A0EBFD83CF42&utm_source=rss&utm_medium=rss
---

## Overview
Kimai, an open-source time tracking application, contains a vulnerability (CVE-2026-52824) in its Docker image configuration where a hardcoded default value is assigned to the APP_SECRET environment variable. When this value is not overridden by an administrator, an unauthenticated attacker can leverage the known secret to forge HMAC-protected authentication artifacts, including KIMAI_REMEMBER cookies and login links. This allows the attacker to bypass authentication and gain full access to any user account, including administrative accounts, provided the account does not have two-factor authentication enabled. This issue was fixed in version 2.58.0, which now forces the generation of a random secret if no operator-provided value exists.

## Impact
Successful exploitation allows unauthenticated attackers to perform account takeover, granting full unauthorized access to the target Kimai installation and associated data.

## Recommendation
- Upgrade Kimai to version 2.58.0 or later immediately.
- Audit existing Docker deployments to ensure the APP_SECRET environment variable is set to a unique, securely generated value.
- If an immediate upgrade is not possible, rotate the APP_SECRET to a unique value and ensure all active sessions are invalidated.
