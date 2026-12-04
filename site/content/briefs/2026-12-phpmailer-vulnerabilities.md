---
brief_id: brief-2026-12-04-phpmailer-vulnerabilities
event_id: brief-2026-12-04-phpmailer-vulnerabilities
revision: 1
activity_at: "2026-12-04T13:59:53Z"
title: 'PHPMailer: Multiple vulnerabilities'
slug: 2026-12-phpmailer-vulnerabilities
description: PHPMailer is affected by multiple vulnerabilities that can be leveraged by a remote attacker to bypass security controls, disclose sensitive information, manipulate data, redirect emails, conduct spoofing and phishing, or cause a denial-of-service condition.
date: "2026-12-04T13:59:53Z"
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
  likelihood: roughly even chance
qa_status:
  verdict: pass_with_fixes
  validation_status: Awaiting vendor technical advisory to define specific version range and patch availability.
vendors:
  - PHPMailer
products:
  - PHPMailer
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5012
action_plan:
  priority: enrich_before_decision
  owners:
    - IT Operations
    - CTI
  enrichment_needed:
    - item: CVE Identifiers and affected version ranges
      owner: CTI
      reason: The source lacks technical identifiers necessary to scope internal patching requirements.
      evidence: Source does not list CVE IDs.
  mitigation_plan:
    - priority: short_term
      action: Inventory applications utilizing PHPMailer and monitor official project communications for security updates.
      owner: IT Operations
      addresses: PHPMailer
      evidence: Source identifies multiple vulnerabilities in PHPMailer.
---

## Overview

PHPMailer is affected by multiple vulnerabilities that can be exploited by a remote attacker. These issues may allow an attacker to bypass security controls, disclose sensitive information, manipulate data, redirect emails to attacker-controlled domains, conduct spoofing and phishing attacks, or cause a denial-of-service (DoS) condition. The source does not provide specific CVE identifiers or version information at this time.
