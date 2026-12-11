---
brief_id: brief-2026-12-02-redhat-vulnerabilities
event_id: brief-2026-12-02-redhat-vulnerabilities
revision: 1
activity_at: "2026-12-02T11:20:34Z"
title: 'Red Hat Enterprise Linux: Multiple security vulnerabilities'
slug: 2026-12-redhat-vulnerabilities
description: Red Hat Enterprise Linux is affected by multiple vulnerabilities in the perl-Net-DNS, libmodulemd, json-glib, libreswan, and idna packages that could result in denial of service, security bypass, information disclosure, file manipulation, spoofing, or privilege escalation.
date: "2026-12-02T11:20:34Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "3"
  rating: B3
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Content derived directly from the provided BSI advisory.
vendors:
  - Red Hat
products:
  - Red Hat Enterprise Linux
affected_os:
  - Red Hat Enterprise Linux
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4896
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Perform an inventory of all RHEL systems running the listed packages (perl-Net-DNS, libmodulemd, json-glib, libreswan, idna).
      owner: IT Operations
      due: 48h
      evidence: Source lists these as the affected components.
    - action: Monitor Red Hat official security errata for package-specific updates.
      owner: CTI
      due: Ongoing
      evidence: Source identifies vulnerabilities in core RHEL packages.
  enrichment_needed:
    - item: CVE identifiers and specific fixed versions for the affected packages.
      owner: CTI
      reason: The source advisory does not list specific CVE IDs or fixed versions required for automated patching.
      evidence: Advisory is currently high-level and lacks technical details.
---

## Overview

Red Hat has disclosed multiple vulnerabilities affecting several packages within Red Hat Enterprise Linux, including perl-Net-DNS, libmodulemd, json-glib, libreswan, and idna. Exploitation of these flaws may allow a remote or local attacker to manipulate files, induce a denial-of-service condition, bypass security controls, disclose sensitive information, or perform spoofing and redirection attacks. Potential privilege escalation is also noted as an outcome for certain attack paths. Specific CVE identifiers and technical details for these vulnerabilities are currently missing from the primary advisory.

## Recommendation

- Identify and audit installations of Red Hat Enterprise Linux currently running the vulnerable packages perl-Net-DNS, libmodulemd, json-glib, libreswan, and idna.
- Monitor the official Red Hat Security Advisory (RHSA) portal for upcoming patch releases and security errata corresponding to these specific packages.
- Apply security updates as soon as they are made available by Red Hat to mitigate the risk of potential exploitation.
