---
brief_id: brief-2026-12-16-gnu-emacs-rce
event_id: brief-2026-12-16-gnu-emacs-rce
revision: 2
activity_at: "2026-12-23T21:06:37Z"
revision_history:
  - revision: 2
    at: "2026-12-23T21:06:37Z"
    checksum: sha256:1268fd388ad90bc633bb4fc1c891e5688a4ff16c6328d2787488b7300a48b0a4
    summary: added coverage for Emacs +5 products
    changed_fields:
      - action_plan
      - affected_products
      - affected_vendors
      - content
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - summary
      - title
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-158908
title: 'GNU Emacs Gnus: Arbitrary Lisp code execution (CVE-2026-158908)'
slug: 2026-12-gnu-emacs-rce
description: GNU Emacs Gnus contains a vulnerability where the X-Draft-From header is not properly escaped, allowing an NNTP or IMAP server to inject and execute arbitrary Lisp code in the user's Emacs session.
date: "2026-12-16T22:07:26Z"
lastmod: "2026-12-23T20:54:05Z"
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
vendors:
  - GNU
  - Red Hat
products:
  - Emacs
  - GNU Emacs
  - Red Hat Enterprise Linux 10
  - Red Hat Enterprise Linux 6
  - Red Hat Enterprise Linux 7
  - Red Hat Enterprise Linux 8
  - Red Hat Enterprise Linux 9
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1203
    technique_name: Exploitation for Client Execution
    evidence: Ein entfernter, anonymer Angreifer kann eine Schwachstelle in GNU Emacs ausnutzen, um beliebigen Programmcode auszuführen.
    confidence_band: high
cves:
  - id: CVE-2026-158908
    cvss: 8.8
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5267
  - https://nvd.nist.gov/vuln/detail/CVE-2026-158908
  - https://cveawg.mitre.org/api/cve/CVE-2026-158908
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Monitor process lineage for Emacs spawning unusual child processes such as sh, bash, powershell, or cmd.exe.
      technique_id: T1203
      data_needed:
        - Endpoint process creation logs
        - Sysmon Event ID 1
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: A remote, anonymous attacker can exploit a vulnerability in GNU Emacs to execute arbitrary program code.
    - lead: Identify users with Emacs Gnus configuration files or sessions active with external NNTP or IMAP services.
      data_needed:
        - Application usage logs
        - Process execution history for emacs
        - Network connection logs to NNTP/IMAP ports
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: A group name supplied by an NNTP or IMAP server can run as Lisp in the user's Emacs session.
  mitigation_plan:
    - priority: immediate
      action: Disable subscription to untrusted NNTP or IMAP groups within the Gnus configuration until updates are applied.
      addresses: CVE-2026-158908
      evidence: Avoid subscribing to untrusted NNTP or IMAP groups in Gnus, or avoid creating drafts in such groups.
updates:
  - at: "2026-12-23T20:54:05Z"
    level: L2
    summary: added coverage for Emacs +5 products
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-158908
---

## Overview
A flaw was identified in the Gnus component of GNU Emacs. The X-Draft-From header stores the group name without proper escaping. When a user sends a draft, the system parses the header and evaluates the content. Consequently, an attacker providing a malicious group name via an NNTP or IMAP server can trigger the execution of arbitrary Lisp code within the context of the user's Emacs session.

## Impact
An attacker can achieve arbitrary Lisp code execution by leveraging a malicious group name supplied via NNTP or IMAP. This impacts the confidentiality, integrity, and availability of the affected system.

## Recommendation
- Avoid subscribing to untrusted NNTP or IMAP groups in Gnus.
- Avoid creating drafts while connected to untrusted NNTP or IMAP groups.
- Organizations using Red Hat Enterprise Linux 7, 8, 9, or 10 should monitor vendor security channels for available updates to the 'emacs' package.
