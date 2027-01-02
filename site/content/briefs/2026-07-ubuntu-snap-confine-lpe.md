---
brief_id: brief-2026-07-ubuntu-snap-confine-lpe
event_id: brief-2026-07-ubuntu-snap-confine-lpe
revision: 2
activity_at: "2027-01-02T07:07:05Z"
revision_history:
  - revision: 2
    at: "2027-01-02T07:07:05Z"
    checksum: sha256:42021715814099ccec0abeadaab70730ae4999fb3fb67fae07b6d0de5927d0fe
    summary: 'added detection rule: Suspicious Udev Rule Creation in Run Directory'
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cpes
      - cves
      - exploitation_evidence
      - has_poc
      - lastmod
      - poc_references
      - priority
      - priority_score
      - priority_signals
      - qa_status
      - references
      - rules
      - source_assessment
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=DA610A9B-A928-5F42-8E27-DB63F1D1ABE7&utm_source=rss&utm_medium=rss
title: 'Canonical snapd: Local privilege escalation in snap-confine (CVE-2026-8933)'
slug: 2026-07-ubuntu-snap-confine-lpe
description: A local privilege escalation vulnerability exists in snap-confine due to a race condition and insecure symlink handling when initializing mount namespaces on installations configured with file capabilities, allowing an unprivileged local user to execute arbitrary code as root.
date: "2026-07-22T11:20:49Z"
lastmod: "2027-01-02T07:06:06Z"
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
  validation_status: Checked against CVE record details, exploit documentation, and advisory text.
cpes:
  - cpe:2.3:a:canonical:snapd:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=DA610A9B-A928-5F42-8E27-DB63F1D1ABE7&utm_source=rss&utm_medium=rss
tags:
  - privilege-escalation
  - vulnerability
  - linux
  - ubuntu
  - local-access
  - snapd
  - local-exploit
vendors:
  - Canonical
products:
  - snap-confine
  - snapd
  - Ubuntu 22.04 LTS
  - Ubuntu 24.04 LTS
  - Ubuntu 25.10
  - Ubuntu 26.04 LTS
product_versions:
  - product: snapd
    range: 2.75.0 to 2.76.0
affected_os:
  - Ubuntu 22.04 LTS
  - Ubuntu 24.04 LTS
  - Ubuntu 25.10
  - Ubuntu 26.04 LTS
  - Ubuntu Desktop 24.04
  - Ubuntu Desktop 25.10
  - Ubuntu Desktop 26.04
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: A vulnerability in snap-confine lets an unprivileged user gain root access on affected Ubuntu Desktop systems.
    confidence_band: high
cves:
  - id: CVE-2026-8933
    cvss: 7.8
    kev_status: "false"
references:
  - https://hackread.com/ubuntu-desktop-vulnerability-local-access-root-control/
  - https://thehackernews.com/2026/07/ubuntu-snap-confine-flaw-could-give.html
  - https://sploitus.com/exploit?id=DA610A9B-A928-5F42-8E27-DB63F1D1ABE7&utm_source=rss&utm_medium=rss
  - https://cveawg.mitre.org/api/cve/CVE-2026-8933
rules:
  - title: Suspicious Udev Rule Creation in Run Directory
    description: 'Detects exploitation of CVE-2026-8933: creation of udev rules inside /run/udev/rules.d/ by non-package manager processes, which can be leveraged for local privilege escalation.'
    platform: sigma
    severity: high
    tactics:
      - privilege_escalation
    techniques:
      - T1546
    data_sources:
      - file_event
rules_count: 1
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Upgrade snapd to version 2.76.1 or later on all systems running affected releases.
      owner: IT Operations
      due: 24h
      evidence: Canonical lists snapd 2.75.0 up to but not including 2.76.1 as affected, fixed in 2.76.1.
  hunt_leads:
    - lead: Hunt for unauthorized files created within /run/udev/rules.d/ or unexpected process execution spawned by systemd-udevd.
      technique_id: T1068
      data_needed:
        - File creation logs for /run/udev/rules.d/
        - Process execution auditing logs for systemd-udevd child processes
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Point it at /run/udev/rules.d/, write a rule with a PROGRAM= line, and systemd-udevd runs that program as root on the next device event.
  mitigation_plan:
    - priority: immediate
      action: Upgrade snapd to 2.76.1 or later.
      owner: IT Operations
      addresses: CVE-2026-8933
      evidence: Canonical lists snapd 2.75.0 up to but not including 2.76.1 as affected, fixed in 2.76.1.
  gaps:
    - Comprehensive asset inventory for vulnerable snapd instances across multi-distribution environments.
updates:
  - at: "2026-07-22T18:38:20Z"
    level: L1
    summary: OS ubuntu desktop 24.04; OS ubuntu desktop 25.10; OS ubuntu desktop 26.04
    sources:
      - the-hacker-news
    source_urls:
      - https://thehackernews.com/2026/07/ubuntu-snap-confine-flaw-could-give.html
  - at: "2027-01-02T07:06:06Z"
    level: L2
    summary: 'added detection rule: Suspicious Udev Rule Creation in Run Directory'
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=DA610A9B-A928-5F42-8E27-DB63F1D1ABE7&utm_source=rss&utm_medium=rss
---

## Overview

A local privilege escalation vulnerability exists in snap-confine, a core set-capabilities component used internally by Canonical snapd to construct secure execution environments for snap applications. This issue uniquely affects versions of snap-confine configured with file capabilities rather than standard set-uid-root installations. Due to a flaw in how privilege boundaries or security sandboxes are initialized when the binary runs under limited ambient capabilities, a local unprivileged attacker can exploit this behavior to bypass intended restrictions. Canonical lists snapd versions from 2.75.0 up to but not including 2.76.1 as affected, with the fix released in version 2.76.1.

## Attack Chain

- The unprivileged attacker executes the exploit process to interact with snap-confine during the creation of a mount namespace for a snap application.
- Because the build runs with file capabilities such as `CAP_CHOWN` and `CAP_DAC_OVERRIDE` under the caller user ID, the scratch directory under `/tmp` remains under the caller's control until a late `chown` operation.
- Replicated files are created using `open(O_CREAT|O_TRUNC)` without `O_NOFOLLOW`, allowing the process to follow a symlink planted by the attacker.
- By winning the race conditions, snap-confine creates a root-owned file at an attacker-chosen path, such as pointing it at `/run/udev/rules.d/`.
- The attacker writes a rule containing a `PROGRAM=` line into the targeted directory.
- systemd-udevd executes the specified program as root upon the next device event, leading to arbitrary code execution and full root privilege escalation.

## Impact

An unprivileged local user can elevate their privileges to full root authority on vulnerable hosts, potentially compromising system integrity and confidentiality.

## Recommendation

- Upgrade snapd to version 2.76.1 or later on all affected Ubuntu distributions and installations.
- Audit local user accounts and file systems for unauthorized root-owned files or unexpected udev rules placed in `/run/udev/rules.d/`.
- Monitor process execution logs for unexpected child processes spawned by systemd-udevd.
