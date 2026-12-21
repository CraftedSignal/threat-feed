---
brief_id: brief-2026-09-siemens-siveillance
event_id: brief-2026-09-siemens-siveillance
revision: 3
activity_at: "2026-12-21T19:42:26Z"
revision_history:
  - revision: 2
    at: "2026-12-21T19:42:26Z"
    checksum: sha256:a41f2337f4eda13d004adbe49b9a00ce20b8af047707bd1f1e83480e0c72b7da
    summary: Updated action_plan, content, lastmod, summary, ttps
    changed_fields:
      - action_plan
      - content
      - lastmod
      - summary
      - ttps
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:0e674f16dfbae85515a1980558351219c39051f72cb3fc786e2bac266a810778
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Arbitrary File Upload Vulnerability in Siemens Siveillance Control
slug: 2026-09-siemens-siveillance
description: The Siemens OIS file-upload vulnerability requires adjacent-network access and low privileges and could permit root compromise; apply the fixed release for the matching Control/Control Pro branch.
date: "2026-09-22T16:47:18Z"
lastmod: "2026-12-21T19:41:57Z"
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
  validation_status: Verified against CISA ICSA-26-265-03.
tags:
  - ics
  - scada
  - cve-2026-50093
  - arbitrary-file-upload
vendors:
  - Siemens
products:
  - Siveillance Control (V3.0 < 3.0.22.2177, V4.0 < 4.0.11.2177)
  - Siveillance Control Pro (V3.0 < 3.0.12.2173, V4.0 < 4.0.9.2178)
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Successful exploitation of this vulnerability could allow an attacker to gain root access on the host system.
    confidence_band: high
cves:
  - id: CVE-2026-50093
    cvss: 9
    epss: 0.00215
    kev_status: "false"
references:
  - https://www.cisa.gov/news-events/ics-advisories/icsa-26-265-03
  - https://cert-portal.siemens.com/productcert/html/ssa-254516.html
  - https://www.cve.org/CVERecord?id=CVE-2026-50093
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - Security Operations
  immediate_actions:
    - action: Audit exposure of Siemens Siveillance Control interfaces to the public internet.
      owner: Security Operations
      due: 24h
      evidence: CISA recommends minimizing network exposure and ensuring devices are not accessible from the internet.
  hunt_leads:
    - lead: With the OIS administrator, review server-side uploaded files and privileged account or configuration changes against authorized maintenance. Escalate unexplained artifacts for investigation; the source does not supply a portable event schema or a CVE-specific automated detection.
      technique_id: T1068
      data_needed:
        - OIS server uploaded-file inventory and approved change records
        - Privileged OIS host account or configuration audit records, if collected
      disposition: close_gap_first
      evidence: Siemens SSA-254516 describes arbitrary file upload in the OIS web module with possible root-level host access.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to the specified patched versions (V3.0.12.2173, V3.0.22.2177, V4.0.9.2178, or V4.0.11.2177).
      owner: IT Operations
      addresses: CVE-2026-50093
      evidence: Siemens vendor fix recommendations.
---

## Scope

CVE-2026-50093 affects the OIS web module in Siemens Siveillance Control and Siveillance Control Pro. The vendor assessment requires adjacent-network access and low privileges; it is not an unauthenticated internet-wide condition. Arbitrary file upload could enable root access and full compromise of the affected OIS host. This describes potential impact, not an observed successful compromise or campaign.

## Impact

A successful attack could compromise the confidentiality, integrity and availability of the affected host. The cited evidence does not establish a completed intrusion, exfiltration or lateral-movement sequence. Applicability and fixed versions differ for each product and3.x/4.x branch.

## Recommendation


- Patch affected systems immediately by upgrading to the following versions:
 - Siveillance Control Pro V3.0 to V3.0.12.2173 or later.
 - Siveillance Control Pro V4.0 to V4.0.9.2178 or later.
 - Siveillance Control V3.0 to V3.0.22.2177 or later.
 - Siveillance Control V4.0 to V4.0.11.2177 or later.
- Isolate Siveillance Control servers from the public internet using firewalls and access control lists to prevent external reachability.
- Restrict access to the OIS web interface to authorized management subnets only.
- Implement network segmentation between the control system network and business IT networks to mitigate potential lateral movement following a compromise.
