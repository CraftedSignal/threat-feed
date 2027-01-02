---
brief_id: brief-2027-01-02-email-mime-perl-vulnerabilities
event_id: brief-2027-01-02-email-mime-perl-vulnerabilities
revision: 1
activity_at: "2027-01-02T18:59:46Z"
title: 'Email-MIME for Perl: Multiple parsing and header handling vulnerabilities (CVE-2026-120363, CVE-2026-120603, CVE-2026-120604)'
slug: 2027-01-email-mime-perl-vulnerabilities
description: Multiple vulnerabilities affect the Email-MIME module for Perl before version 1.955, involving extra address parsing from encoded display names, whitespace collapsing in folded headers, and missing content parsing for message parts without headers.
date: "2027-01-02T18:59:46Z"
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
  validation_status: Checked against oss-security mailing list and MITRE CVE records.
tags:
  - perl
  - cpan
  - email-mime
  - vulnerability
  - parsing
products:
  - Email-MIME
product_versions:
  - product: Email-MIME
    range: < 1.955
cves:
  - id: CVE-2026-120363
    kev_status: "false"
  - id: CVE-2026-120603
    kev_status: "false"
  - id: CVE-2026-120604
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1352
  - https://cveawg.mitre.org/api/cve/CVE-2026-120363
  - https://cveawg.mitre.org/api/cve/CVE-2026-120603
  - https://cveawg.mitre.org/api/cve/CVE-2026-120604
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Application Security
  immediate_actions:
    - action: Upgrade Email-MIME to version 1.955 or later to address CVE-2026-120363, CVE-2026-120603, and CVE-2026-120604.
      owner: IT Operations
      due: 7d
      evidence: Email-MIME versions before 1.955 for Perl are affected by multiple parsing vulnerabilities.
  mitigation_plan:
    - priority: short_term
      action: Upgrade Email-MIME to 1.955 or later.
      owner: IT Operations
      addresses: CVE-2026-120363, CVE-2026-120603, CVE-2026-120604
      evidence: Upgrade to Email-MIME 1.955 or later.
  gaps:
    - Visibility into CPAN module versions deployed across internal Perl applications.
---

## Overview

Multiple vulnerabilities have been disclosed in the Email-MIME module for Perl affecting versions before 1.955. These issues involve improper parsing, handling of encoded display names, and header manipulation that can lead to filter bypasses and address injection in applications using the library.

- CVE-2026-120363: Email::MIME versions from 1.943 before 1.955 return extra addresses from header_str for an encoded display name that contains "=?". An attacker who sends a message can add a recipient to a reply or forwarded message that an application addresses with the returned value.
- CVE-2026-120603: Email::MIME versions before 1.955 collapse whitespace in folded Content-Type and Content-Disposition headers, hiding message parts from filters. An attacker can send a message in which a filter based on Email-MIME does not see an attachment that the recipient's mail software shows.
- CVE-2026-120604: Email::MIME versions before 1.955 do not return the content of message parts without headers, hiding it from filters. An attacker can send a message with text that a filter using walk_parts does not see and that is still passed on to the recipient.

## Recommendation

- Upgrade Email-MIME to version 1.955 or later across all affected Perl applications and environments to address CVE-2026-120363, CVE-2026-120603, and CVE-2026-120604.
