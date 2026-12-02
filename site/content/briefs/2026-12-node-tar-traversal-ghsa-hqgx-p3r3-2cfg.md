---
brief_id: brief-2026-12-02-node-tar-traversal-ghsa-hqgx-p3r3-2cfg
event_id: brief-2026-12-02-node-tar-traversal-ghsa-hqgx-p3r3-2cfg
revision: 1
activity_at: "2026-12-02T05:28:49Z"
title: 'node-tar: Path traversal via SymbolicLink extraction'
slug: 2026-12-node-tar-traversal-ghsa-hqgx-p3r3-2cfg
description: The node-tar library for Node.js fails to correctly restrict SymbolicLink targets on non-Windows platforms, allowing an attacker to escape the extraction directory and read arbitrary files on the host filesystem.
date: "2026-12-02T05:28:49Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:isaacs:tar:*:*:*:*:*:node.js:*:*
has_poc: true
tags:
  - attack.initial-access
  - attack.execution
vendors:
  - isaacs
products:
  - node-tar
product_versions:
  - product: node-tar
    range: < 8.0.0
affected_os:
  - linux
  - macos
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: A malicious tarball (for example an npm package, or any user-uploaded or third-party archive) extracted with default options plants a symlink that resolves to an arbitrary host path on the same filesystem.
    confidence_band: high
cves:
  - id: CVE-2026-140246
    kev_status: "false"
  - id: CVE-2026-31802
    cvss: 5.5
    epss: 0.00287
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-hqgx-p3r3-2cfg
  - https://cveawg.mitre.org/api/cve/CVE-2026-140246
action_plan:
  priority: immediate_escalation
  immediate_actions:
    - action: Upgrade node-tar to version 8.0.0 or later across all projects.
      owner: Software Engineering / DevOps
      due: Immediate
      evidence: Fixed in version 8.0.0.
  hunt_leads:
    - lead: Identify Node.js applications or processes utilizing node-tar library versions prior to 8.0.0 that process untrusted or user-uploaded archives.
      data_needed:
        - software_inventory
        - package_manager_logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: node-tar is a dependency of npm itself and of a large fraction of the ecosystem, so the exposure is broad.
---

## Overview

node-tar is a tar archive manipulation library for Node.js. A path traversal vulnerability (CWE-22 / CWE-59) exists in versions prior to 8.0.0 on non-Windows hosts (Linux/macOS) due to a discrepancy in how backslashes are treated between the containment check and the actual filesystem creation. The containment check treats backslashes as path separators, while the underlying operating system treats them as literal filename characters. A crafted archive can leverage this mismatch to plant a SymbolicLink inside the extraction directory that resolves to a target outside of it.

## Attack Chain

1. Attacker crafts a malicious tar archive containing a directory entry with a backslash-padded name (e.g., "A\\B").
2. Attacker adds a SymbolicLink entry to the archive with a linkpath containing padding sequences (e.g., "A\\B/../../etc/passwd").
3. Victim extracts the archive using default node-tar `tar.x()` options on a Linux or macOS host.
4. node-tar performs a containment check on the linkpath, incorrectly normalizing the backslash as a path separator, causing it to incorrectly conclude the path stays within the target directory.
5. node-tar creates the SymbolicLink on the filesystem, where the backslash is interpreted as a literal part of the directory name, effectively causing the path traversal to reach the intended target outside the extraction directory.
6. A later process or user accesses the planted link, resulting in unauthorized reading of host files such as `/etc/passwd`.

## Impact

Successful exploitation allows arbitrary file read on the host system. The vulnerability does not permit arbitrary file writes, as directory creation and file extraction explicitly reject symlink-based escape attempts. As node-tar is a core dependency of npm and widely used across the Node.js ecosystem, the impact of this escape is broad.

## Recommendation

* Upgrade to node-tar version 8.0.0 or later immediately to receive the fix for CVE-2026-140246.
* Audit and sanitize any archives processed by automated systems using untrusted input until the dependency can be updated.
* Prioritize the update for environments where node-tar is used to process third-party or user-uploaded archives, such as build pipelines or package managers.
