---
brief_id: brief-2026-07-nukeviet-path-traversal
event_id: brief-2026-07-nukeviet-path-traversal
revision: 2
activity_at: "2027-01-02T07:44:40Z"
revision_history:
  - revision: 2
    at: "2027-01-02T07:44:40Z"
    checksum: sha256:8b2b3cb86a15fd382bac2a9c38328c080509b4f667766551950367e63d0ca928
    summary: added coverage for nukeviet (< 4.5.09)
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cpes
      - cves
      - exploitation_evidence
      - lastmod
      - priority_signals
      - qa_status
      - references
      - rules
      - source_assessment
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-54065
title: 'NukeViet CMS: Path traversal arbitrary file deletion in comment module (CVE-2026-54065)'
slug: 2026-07-nukeviet-path-traversal
description: An authenticated administrator can exploit a path traversal vulnerability in NukeViet CMS prior to version 4.5.09 via modules/comment/admin/edit.php and modules/comment/admin/del.php to delete critical application files and cause an outage.
date: "2026-07-13T17:57:37Z"
lastmod: "2027-01-02T07:44:04Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Verified against CVE primary source evidence and NVD details.
cpes:
  - cpe:2.3:a:nukeviet:nukeviet:*:*:*:*:*:*:*:*
tags:
  - path-traversal
  - arbitrary-file-deletion
  - web-vulnerability
  - cms
  - vulnerability
  - denial-of-service
  - cve
vendors:
  - NukeViet
products:
  - NukeViet
product_versions:
  - product: nukeviet
    range: < 4.5.09
  - product: NukeViet
    range: < 4.6.00
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1485
    technique_name: Data Destruction
    evidence: Any file readable by the web server process within NV_ROOTDIR can be permanently deleted. Deleting config.php causes a full application outage and exposes the install wizard.
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1078
    technique_name: Valid Accounts
    subtechnique_id: T1078.003
    subtechnique_name: Local Accounts
    evidence: An authenticated administrator can delete arbitrary files... Log in as an administrator...
    confidence_band: high
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1565
    technique_name: Data Manipulation
    evidence: allowing padding followed by a traversal path to be stored in the database
    confidence_band: high
cves:
  - id: CVE-2026-54065
    cvss: 8.7
    epss: 0.06303
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-c9xg-64p9-f2jj
  - https://nvd.nist.gov/vuln/detail/CVE-2026-54065
  - https://cveawg.mitre.org/api/cve/CVE-2026-54065
action_plan:
  priority: immediate_escalation
  owners:
    - Security Operations
    - Application Administration
  immediate_actions:
    - action: Upgrade NukeViet CMS to version 4.5.09 or later.
      evidence: This issue is fixed in version 4.5.09.
  hunt_leads:
    - lead: Hunt for administrative requests to modules/comment/admin/edit.php and modules/comment/admin/del.php involving traversal patterns or anomalous attach values.
      technique_id: T1565
      data_needed:
        - Web server access logs
        - CMS application audit logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: an authenticated administrator can submit a crafted attach value to modules/comment/admin/edit.php... modules/comment/admin/del.php joins the stored path to NV_UPLOADS_REAL_DIR
  mitigation_plan:
    - priority: immediate
      action: Upgrade NukeViet CMS to version 4.5.09 or later.
      addresses: CVE-2026-54065
      evidence: This issue is fixed in version 4.5.09.
updates:
  - at: "2027-01-02T07:44:04Z"
    level: L2
    summary: added coverage for nukeviet (< 4.5.09)
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-54065
---

## Overview

NukeViet CMS is a multi Content Management System. Prior to version 4.5.09, an authenticated administrator can submit a crafted attach value to modules/comment/admin/edit.php. The handler removes a fixed-length upload prefix without validating containment, allowing padding followed by a traversal path to be stored in the database. When the comment is deleted, modules/comment/admin/del.php joins the stored path to NV_UPLOADS_REAL_DIR and passes it to nv_deletefile(), whose realpath() check restricts deletion only to NV_ROOTDIR rather than the upload directory. This permits the deletion of application files such as config.php, causing a denial of service. This issue is fixed in version 4.5.09.

## Attack Chain

1. An authenticated administrator submits a crafted attach value containing directory traversal sequences and padding to modules/comment/admin/edit.php.
2. The application removes a fixed-length upload prefix without validating containment, storing the resulting traversal path in the database.
3. The administrator triggers the deletion of the affected comment, invoking modules/comment/admin/del.php.
4. The application joins the stored path to NV_UPLOADS_REAL_DIR and passes it to nv_deletefile().
5. The realpath() check restricts deletion only to NV_ROOTDIR instead of the upload directory, allowing the deletion of critical application files such as config.php and causing an outage.

## Impact

Compromise of application integrity and availability, permitting an authenticated administrator to delete critical application files such as config.php and induce an application outage.

## Recommendation

Upgrade NukeViet CMS to version 4.5.09 or later to resolve CVE-2026-54065. Review administrative account activity and comment module administration logs for suspicious path traversal values.
