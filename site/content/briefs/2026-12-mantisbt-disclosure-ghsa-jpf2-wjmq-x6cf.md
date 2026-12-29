---
brief_id: brief-2026-12-28-mantisbt-disclosure-ghsa-jpf2-wjmq-x6cf
event_id: brief-2026-12-28-mantisbt-disclosure-ghsa-jpf2-wjmq-x6cf
revision: 2
activity_at: "2026-12-28T19:07:58Z"
revision_history:
  - revision: 2
    at: "2026-12-29T13:49:47Z"
    checksum: sha256:a0388bec717875c1d21f5c660e2e002ab4a4bc693e7f917dd050649547470e4a
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'MantisBT: Attachment information disclosure (CVE-2026-161167)'
slug: 2026-12-mantisbt-disclosure-ghsa-jpf2-wjmq-x6cf
description: MantisBT versions 2.28.4 and earlier are vulnerable to information disclosure during issue cloning and bulk copying workflows, where private file attachments and metadata are incorrectly exposed in new public issues.
date: "2026-12-28T19:07:58Z"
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
cpes:
  - cpe:2.3:a:mantisbt:mantisbt:*:*:*:*:*:*:*:*
has_poc: true
vendors:
  - MantisBT
products:
  - MantisBT
product_versions:
  - product: MantisBT
    range: <= 2.28.4
cves:
  - id: CVE-2026-161167
    cvss: 7.1
    epss: 0.01064
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-jpf2-wjmq-x6cf
  - https://cveawg.mitre.org/api/cve/CVE-2026-161167
  - https://mantisbt.org/bugs/view.php?id=36985
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Upgrade MantisBT to version 2.29.0 or later
      owner: System Administrator
      evidence: Fixed in version 2.29.0
  gaps:
    - No specific audit log fields were identified in the source to construct a high-confidence Sigma rule for detecting the cloning activity.
---

## Overview
MantisBT is an open source bug tracker. A security vulnerability exists in the file_copy_attachments() function used during issue cloning and bulk-copy workflows. The application fails to preserve the bugnote_id association when copying files from a parent issue, causing attachments originally linked to private bugnotes to lose their access restriction. This results in the attachments becoming public when copied into a new issue. Furthermore, hidden parent-note history metadata is also improperly exposed in the child issue. This issue is fixed in MantisBT version 2.29.0.

## Attack Chain
1. An authenticated low-privileged user (Reporter) identifies a public issue containing attachments linked to private bugnotes.
2. The user initiates a request to clone the public issue and selects the option to copy attachments.
3. The application's file_copy_attachments() function iterates through every row in the bug_file table associated with the source issue.
4. The application inserts these rows into the new child issue without the necessary bugnote_id context, effectively removing the access control linked to the private note.
5. The new child issue is created with public visibility (view_state = VS_PUBLIC).
6. The user retrieves the previously restricted attachments and metadata through the newly created child issue.

## Impact
Successful exploitation allows unauthorized users to access files and metadata originally restricted to private notes, leading to information disclosure.

## Recommendation
- Upgrade MantisBT to version 2.29.0 or later to apply the security patch.
- Review issue tracking workflows that permit cloning or bulk copying of issues to monitor for unexpected file exposure.
