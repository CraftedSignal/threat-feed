---
brief_id: brief-2026-12-03-teamviewer-vulnerabilities
event_id: brief-2026-12-03-teamviewer-vulnerabilities
revision: 3
activity_at: "2026-12-09T13:55:22Z"
revision_history:
  - revision: 2
    at: "2026-12-09T13:55:22Z"
    checksum: sha256:ca8123a87262f87d7f91cefdc081e9957c772e939f76ab006b7e359a6c4d1ade
    summary: poc_available; added CVE-2026-125690
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=4C87A16D-85CB-565B-BBDF-590780416438&utm_source=rss&utm_medium=rss
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:5cad0d09ea4ef5da279c455d9b282de35b7fa4f3ba75435372d18049431c542b
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'TeamViewer: Multiple vulnerabilities'
slug: 2026-12-teamviewer-vulnerabilities
description: TeamViewer contains multiple vulnerabilities that could allow an attacker to gain administrator privileges, execute arbitrary code, manipulate files, disclose information, or trigger a denial-of-service condition.
date: "2026-12-03T13:54:06Z"
lastmod: "2026-12-09T13:53:26Z"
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
  validation_status: Content matches source; further investigation of vendor site required once patches are released.
cpes:
  - cpe:2.3:a:teamviewer:teamviewer:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=4C87A16D-85CB-565B-BBDF-590780416438&utm_source=rss&utm_medium=rss
vendors:
  - TeamViewer
products:
  - TeamViewer
cve_verification:
  CVE-2026-125690:
    status: verified
    source: nvd
    checked_at: 2026-12-09T12:03:17.785353934Z
cves:
  - id: CVE-2026-125690
    cvss: 10
    epss: 0.08437
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4982
  - https://techcrunch.com/2026/12/08/teamviewer-urges-immediate-software-update-after-new-bug-allows-hackers-to-take-control-of-users-devices
  - https://sploitus.com/exploit?id=4C87A16D-85CB-565B-BBDF-590780416438&utm_source=rss&utm_medium=rss
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all deployed TeamViewer versions across the environment.
      owner: IT Operations
      due: 48h
      evidence: Source confirms vulnerabilities in TeamViewer; inventorying is a prerequisite for patching.
  enrichment_needed:
    - item: Affected version numbers and CVE IDs
      owner: CTI
      reason: The current advisory does not list specific versions or CVEs to target.
      evidence: Source identifies vulnerabilities but provides no specific version scope.
  mitigation_plan:
    - priority: immediate
      action: Apply security patches as soon as they are announced by TeamViewer.
      owner: IT Operations
      addresses: Unspecified vulnerabilities in TeamViewer
      evidence: Source warns of multiple high-severity vulnerabilities.
updates:
  - at: "2026-12-09T13:53:26Z"
    level: L2
    summary: poc_available; added CVE-2026-125690
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=4C87A16D-85CB-565B-BBDF-590780416438&utm_source=rss&utm_medium=rss
---

## Overview

Multiple vulnerabilities have been identified in TeamViewer. Successful exploitation of these vulnerabilities allows an attacker to perform several actions, including:

- Gaining administrator privileges.
- Executing arbitrary code in the context of the current user.
- Manipulating files.
- Information disclosure.
- Triggering a denial-of-service (DoS) condition.

## Recommendation

- Monitor the official TeamViewer security portal for specific version updates and patch releases.
- Identify and inventory all instances of TeamViewer across the enterprise to ensure readiness for remediation once updates are available.
- Apply security updates immediately upon release by the vendor.
