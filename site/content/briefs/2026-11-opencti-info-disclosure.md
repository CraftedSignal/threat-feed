---
brief_id: brief-2026-11-30-opencti-info-disclosure
event_id: brief-2026-11-30-opencti-info-disclosure
revision: 3
activity_at: "2026-12-08T15:59:37Z"
revision_history:
  - revision: 2
    at: "2026-12-02T11:19:02Z"
    checksum: sha256:f36d9a407f988f09d336facdde3fa4e20cdf9bd1d55bac67291cb1183e05cfd5
    summary: added coverage for OpenCTI
    changed_fields:
      - action_plan
      - lastmod
      - references
      - severity
      - ttps
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4931
  - revision: 3
    at: "2026-12-08T15:59:37Z"
    checksum: sha256:3c1acafd255bed7e136f931e400fb216fbab595cc8c0c70c45e583cb3f687735
    summary: added coverage for OpenCTI
    changed_fields:
      - action_plan
      - lastmod
      - references
      - ttps
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5064
title: 'OpenCTI: Information disclosure vulnerability'
slug: 2026-11-opencti-info-disclosure
description: An information disclosure vulnerability in OpenCTI can be exploited by a remote, authenticated attacker.
date: "2026-11-30T18:32:39Z"
lastmod: "2026-12-08T15:58:43Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Information provided is based on BSI alert; no specific patch version was provided in the source.
vendors:
  - OpenCTI
products:
  - OpenCTI
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1498
    technique_name: Network Denial of Service
    evidence: Ein entfernter, authentisierter Angreifer kann eine Schwachstelle in OpenCTI ausnutzen, um einen Denial of Service Angriff durchzuführen.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Ein entfernter, authentisierter Angreifer kann mehrere Schwachstellen in OpenCTI ausnutzen, um einen Cross-Site Scripting Angriff durchzuführen oder Benutzerrechte bis hin zu Adminrechten zu erhalten.
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4869
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4931
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5064
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all OpenCTI instances in the environment.
      owner: IT Operations
      due: 48h
      evidence: Inventorying the named product is a required prerequisite for applying future patches.
  enrichment_needed:
    - item: Fixed release version
      owner: CTI
      reason: The source advisory does not list a version to upgrade to.
      evidence: Source only mentions the vulnerability exists.
    - item: Vulnerability details / CVE identifier
      owner: CTI
      reason: Tracking official vendor updates requires a CVE identifier to map to specific release versions.
      evidence: Advisory provided by BSI with no specific CVE or version data.
  hunt_leads:
    - lead: Monitor administrative logs for abnormal data export or unauthorized access attempts from authenticated users.
      data_needed:
        - OpenCTI audit logs
        - Web server access logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The vulnerability involves authenticated information disclosure, which would manifest as unexpected data access patterns.
    - lead: Unusual platform resource consumption or service restarts initiated by authenticated accounts.
      technique_id: T1498
      data_needed:
        - OpenCTI application logs
        - Web server access/error logs
        - System resource monitoring metrics
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Remote, authenticated users can trigger a denial-of-service condition.
    - lead: Monitor application access logs for unusual privilege escalation patterns, such as multiple failed permission attempts followed by successful administrative function access.
      data_needed:
        - application access logs
        - audit logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, authentisierter Angreifer kann mehrere Schwachstellen in OpenCTI ausnutzen, um einen Cross-Site Scripting Angriff durchzuführen oder Benutzerrechte bis hin zu Adminrechten zu erhalten.
  mitigation_plan:
    - priority: short_term
      action: Audit authenticated user access to OpenCTI and restrict unnecessary administrative or write permissions.
      owner: IT Operations
      addresses: Denial of Service exploitation
      evidence: The vulnerability requires an authenticated attacker.
    - priority: medium_term
      action: Inventory all OpenCTI instances and monitor official vendor communication for upcoming patch releases to address these vulnerabilities.
      evidence: The advisory indicates vulnerabilities exist, but does not provide remediation details.
updates:
  - at: "2026-12-02T11:16:53Z"
    level: L2
    summary: added coverage for OpenCTI
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4931
  - at: "2026-12-08T15:58:43Z"
    level: L1
    summary: added coverage for OpenCTI
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5064
---

## Overview

The German Federal Office for Information Security (BSI) reports an information disclosure vulnerability in OpenCTI. A remote, authenticated attacker can exploit this flaw to access sensitive information. No CVE identifier is provided in the source documentation.

## Recommendation

- Review OpenCTI security documentation and BSI advisory WID-SEC-2026-4869 for official patch release information.
- Monitor the OpenCTI vendor security notifications for updates to address this information disclosure flaw.
