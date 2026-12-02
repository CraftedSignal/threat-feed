---
brief_id: brief-2026-09-02-seaweedfs-iam-auth-bypass
event_id: brief-2026-09-02-seaweedfs-iam-auth-bypass
revision: 2
activity_at: "2026-12-02T22:50:48Z"
revision_history:
  - revision: 2
    at: "2026-12-02T22:50:48Z"
    checksum: sha256:341936edc1a92835005cf1091501f0d1af9138b8aa84d7f189e169eb120f823e
    summary: added coverage for SeaweedFS filer (< 4.24)
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cpes
      - cves
      - exploitation_evidence
      - has_poc
      - lastmod
      - poc_references
      - references
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=68FA1E38-8880-52B8-8DD6-D172F051974E&utm_source=rss&utm_medium=rss
title: 'SeaweedFS Filer: Unauthenticated IAM gRPC service access (CVE-2026-72920)'
slug: 2026-09-seaweedfs-iam-auth-bypass
description: SeaweedFS versions prior to 4.24 contain an authentication and authorization bypass in the filer's gRPC IAM service, allowing unauthenticated remote attackers to mint administrative S3 credentials.
date: "2026-09-02T18:03:20Z"
lastmod: "2026-12-02T22:50:08Z"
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
  validation_status: Verified against GHSA advisory content.
cpes:
  - cpe:2.3:a:seaweedfs:filer:*:*:*:*:*:*:*:*
  - cpe:2.3:a:seaweedfs:seaweedfs:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=68FA1E38-8880-52B8-8DD6-D172F051974E&utm_source=rss&utm_medium=rss
tags:
  - cve-2026-72920
  - authentication-bypass
  - storage
vendors:
  - SeaweedFS
products:
  - SeaweedFS
  - SeaweedFS filer
product_versions:
  - product: SeaweedFS
    range: < 4.24
  - product: SeaweedFS filer
    range: < 4.24
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Any client able to reach the filer gRPC port could invoke IAM RPCs to mint credentials and grant itself S3 administrative privileges.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Any client able to reach the filer gRPC port could invoke IAM RPCs... to mint credentials and grant itself S3 administrative privileges.
    confidence_band: high
cves:
  - id: CVE-2026-72920
    cvss: 9.8
    epss: 0.00408
    kev_status: "false"
  - id: CVE-2026-72921
    kev_status: unknown
references:
  - https://github.com/advisories/GHSA-2v6v-25fm-p4fg
  - https://github.com/seaweedfs/seaweedfs/pull/9442
  - https://github.com/advisories/GHSA-gv5w-hfx8-8cwq
  - https://nvd.nist.gov/vuln/detail/CVE-2026-72921
  - https://github.com/seaweedfs/seaweedfs/security/advisories/GHSA-2v6v-25fm-p4fg
  - https://cveawg.mitre.org/api/cve/CVE-2026-72920
  - https://github.com/seaweedfs/seaweedfs/commit/5e8f99f4
  - https://sploitus.com/exploit?id=68FA1E38-8880-52B8-8DD6-D172F051974E&utm_source=rss&utm_medium=rss
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - Security Operations
    - SOC
  immediate_actions:
    - action: Upgrade SeaweedFS to version 4.24.
      owner: IT Operations
      due: 24h
      evidence: Fixed in 4.24.
    - action: Restrict network access to SeaweedFS gRPC port 8888.
      owner: Security Operations
      due: 24h
      evidence: 'Workarounds: Restrict the filer gRPC port to trusted hosts.'
    - action: Upgrade SeaweedFS to version 4.24 or later.
      owner: IT Operations
      due: 24h
      evidence: The advisory confirms this issue is fixed in versions 4.24.
  hunt_leads:
    - lead: Identify unauthorized gRPC calls to the SeaweedFS filer port targeting the SeaweedIdentityAccessManagement service methods CreateUser, CreateAccessKey, or PutUserPolicy.
      technique_id: T1190
      data_needed:
        - Network traffic logs
        - gRPC service audit logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Exploitation involves calling IAM RPCs such as CreateUser, CreateAccessKey, and PutUserPolicy.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to 4.24 and configure jwt.filer_signing.key.
      owner: IT Operations
      addresses: CVE-2026-72920
      evidence: 'Patches: Fixed in 4.24.'
    - priority: immediate
      action: Restrict network access to the SeaweedFS gRPC port to known, authorized management subnets.
      owner: IT Operations
      addresses: CVE-2026-72920
      evidence: The source notes that configuring JWT signing keys in vulnerable versions does not close the path, as the service was not gated by that mechanism.
updates:
  - at: "2026-09-03T00:03:19Z"
    level: L2
    summary: added coverage for SeaweedFS (< 4.24)
    sources:
      - ghsa
    source_urls:
      - https://github.com/advisories/GHSA-gv5w-hfx8-8cwq
  - at: "2026-12-02T22:50:08Z"
    level: L2
    summary: added coverage for SeaweedFS filer (< 4.24)
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=68FA1E38-8880-52B8-8DD6-D172F051974E&utm_source=rss&utm_medium=rss
---

## Overview
SeaweedFS versions prior to 4.24 fail to properly gate the `SeaweedIdentityAccessManagement` gRPC service with mandatory authentication. An unauthenticated attacker with network access to the filer gRPC port can execute administrative methods, including `CreateUser`, `CreateAccessKey`, and `PutUserPolicy`. This allows for the unauthorized creation of S3 administrative credentials, resulting in full compromise of stored objects.

## Impact
Successful exploitation grants an attacker full S3 administrative privileges, enabling total access to stored data. The vulnerability is exploitable remotely without user interaction or prior authentication.

## Recommendation
- Upgrade to SeaweedFS version 4.24 or later immediately.
- If patching is not immediately possible, restrict network access to the filer gRPC port to trusted management interfaces only; note that the source confirms that simply configuring JWT keys in older versions does not resolve the vulnerability.
- Monitor logs for unusual gRPC service requests associated with the `SeaweedIdentityAccessManagement` service.
