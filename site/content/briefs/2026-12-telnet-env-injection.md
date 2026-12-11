---
brief_id: brief-2026-12-03-telnet-env-injection
event_id: brief-2026-12-03-telnet-env-injection
revision: 1
activity_at: "2026-12-03T22:54:50Z"
title: 'Netkit and GNU Inetutils: Telnetd Environment Variable Injection (CVE-2026-141380, CVE-2026-28372)'
slug: 2026-12-telnet-env-injection
description: Publicly available detection tools and proof-of-concept exploits highlight critical environment variable injection vulnerabilities in netkit and GNU inetutils telnet services that can lead to root privilege escalation.
date: "2026-12-03T22:54:50Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Content verified against provided source documents and CVE disclosures.
cpes:
  - cpe:2.3:a:gnu:inetutils:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=F519384F-F10B-55A9-9319-121DED4952A6&utm_source=rss&utm_medium=rss
tags:
  - vulnerability
  - privilege-escalation
  - linux
  - telnet
vendors:
  - Debian
  - GNU
products:
  - GNU inetutils
  - netkit telnetd
  - netkit telnetd-ssl
product_versions:
  - product: GNU inetutils
    range: <= 2.7
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1574.006
    technique_name: Dynamic Linker Hijacking
    evidence: When telnetd executes /bin/login in context root-a-root, AT_SECURE remains 0 and the dynamic linker does not discard variables type LD_*, which enables the linker vector.
    confidence_band: high
cves:
  - id: CVE-2026-141380
    kev_status: "false"
  - id: CVE-2026-28372
    cvss: 7.4
    epss: 0.00409
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-28372
  - https://security-tracker.debian.org/tracker/CVE-2026-141380
  - https://ubuntu.com/security/CVE-2026-28372
  - https://www.openwall.com/lists/oss-security/2026/02/24/1
  - https://sploitus.com/exploit?id=F519384F-F10B-55A9-9319-121DED4952A6&utm_source=rss&utm_medium=rss
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Disable telnetd service and close port 23 across all hosts
      owner: IT Operations
      due: 24h
      evidence: Mitigation documentation in source explicitly recommends disabling telnetd and closing port 23
  hunt_leads:
    - lead: Identify systems with active telnetd processes running as root
      data_needed:
        - Process creation events or process listing telemetry
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Source documentation identifies telnetd running as root as a critical vector for CVE-2026-141380
  mitigation_plan:
    - priority: immediate
      action: Uninstall telnetd-ssl and netkit packages
      owner: IT Operations
      addresses: CVE-2026-141380
      evidence: Source explicitly recommends purging these packages
---

## Overview

Research has identified critical pre-authentication environment variable injection vulnerabilities in popular Telnet daemon implementations, specifically netkit (`telnetd`, `telnetd-ssl`) and GNU `inetutils-telnetd`. 

CVE-2026-141380 affects netkit-based daemons. When `telnetd` is executed as root, the dynamic linker fails to discard sensitive environment variables (such as those prefixed with `LD_`), enabling arbitrary code execution and root privilege escalation via the `NEW-ENVIRON` Telnet option. 

CVE-2026-28372 affects GNU `inetutils-telnetd` (through version 2.7) by leveraging the insecure handling of systemd credentials introduced in `util-linux` 2.40. An unprivileged local user can create a `login.noauth` file to trigger the escalation.

## Impact

Successful exploitation allows unauthenticated attackers to execute arbitrary code with root privileges. The risk is significantly elevated for systems running these daemons as root or on systems utilizing `util-linux` 2.40 or later.

## Recommendation

1. Immediately disable all Telnet services and close TCP port 23 across the enterprise.
2. Purge telnetd packages (including `telnetd-ssl`, netkit, and GNU inetutils) from all production systems and migrate to SSH.
3. If Telnet must remain active temporarily for legacy purposes, restrict port 23 via firewall to isolated management networks only.
4. Use the provided detector scripts to inventory systems for vulnerable daemons and confirm remediations after applying vendor patches.
