---
brief_id: brief-2026-05-samba-ntfs-reparse-point-flaw
event_id: brief-2026-05-samba-ntfs-reparse-point-flaw
revision: 2
activity_at: "2027-01-02T07:19:51Z"
revision_history:
  - revision: 2
    at: "2027-01-02T07:19:51Z"
    checksum: sha256:b1c1006351dab2b8c7b22d0d177ab8da6f07471300f7fd72ec3bc41e46e2e022
    summary: poc_available
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=B2FFEF85-3F5E-550F-B73A-FEECD5A3F35F&utm_source=rss&utm_medium=rss
title: Samba NTFS Reparse Point Vulnerability (CVE-2026-1933)
slug: 2026-05-samba-ntfs-reparse-point-flaw
description: CVE-2026-1933 describes a vulnerability in Samba's handling of NTFS-style reparse points on read-only shares, allowing authenticated users with filesystem write permissions to modify reparse point metadata and potentially alter SMB-visible file behavior.
date: "2026-05-27T14:19:21Z"
lastmod: "2027-01-02T07:19:12Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:a:redhat:openshift_container_platform:4.0:*:*:*:*:*:*:*
  - cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*
  - cpe:2.3:o:redhat:enterprise_linux:10.0:*:*:*:*:*:*:*
  - cpe:2.3:o:redhat:enterprise_linux:7.0:*:*:*:*:*:*:*
  - cpe:2.3:o:redhat:enterprise_linux:8.0:*:*:*:*:*:*:*
  - cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=B2FFEF85-3F5E-550F-B73A-FEECD5A3F35F&utm_source=rss&utm_medium=rss
tags:
  - cve
  - cve-2026-1933
  - samba
  - reparse point
  - privilege escalation
  - smb
vendors:
  - Red Hat
  - Samba
products:
  - Samba
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
cve_verification:
  CVE-2026-1933:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:19:12.349247346Z
cves:
  - id: CVE-2026-1933
    cvss: 7.1
    epss: 0.00986
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-1933
  - https://access.redhat.com/security/cve/CVE-2026-1933
  - https://bugzilla.redhat.com/show_bug.cgi?id=2447317
  - https://bugzilla.samba.org/show_bug.cgi?id=15992
  - https://sploitus.com/exploit?id=B2FFEF85-3F5E-550F-B73A-FEECD5A3F35F&utm_source=rss&utm_medium=rss
rules:
  - title: Detect Samba Reparse Point Manipulation on Read-Only Shares
    description: Detects CVE-2026-1933 exploitation -- Attempts to create or modify NTFS reparse points on Samba shares configured as read-only.
    platform: sigma
    severity: medium
    tactics:
      - privilege_escalation
    techniques:
      - T1068
    data_sources:
      - file_event
      - windows
  - title: Detect Suspicious File Attribute Modification via SMB
    description: Detects suspicious modification of file attributes via SMB, which can be related to CVE-2026-1933 exploitation.
    platform: sigma
    severity: low
    tactics:
      - privilege_escalation
    techniques:
      - T1068
    data_sources:
      - file_event
      - windows
rules_count: 2
updates:
  - at: "2027-01-02T07:19:12Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=B2FFEF85-3F5E-550F-B73A-FEECD5A3F35F&utm_source=rss&utm_medium=rss
---

## Overview

CVE-2026-1933 identifies a flaw in Samba's handling of NTFS-style reparse points. Specifically, on Samba shares configured with `read only = yes`, a missing SMB-layer access check allows authenticated users who possess underlying filesystem write permissions to manipulate reparse point metadata. This vulnerability enables such users to create or delete reparse points, even on exports that are intended to be read-only. The vulnerability was published on 2026-05-27 and affects Samba implementations utilizing NTFS-style reparse points. This can lead to unauthorized modification of file behavior visible over SMB, including the conversion of files into symbolic links or other reparse point types, potentially disrupting file access and integrity.

## Attack Chain

1.  Attacker authenticates to a Samba share configured with `read only = yes`.
2.  Attacker identifies a file or directory suitable for reparse point manipulation.
3.  Attacker uses SMB protocols to send a request to create a new NTFS-style reparse point or modify an existing one.
4.  Samba server receives the SMB request and processes it.
5.  Due to missing SMB-layer access checks, the request bypasses the read-only restriction if the user has underlying filesystem write permissions.
6.  Samba modifies the reparse point metadata on the underlying filesystem.
7.  The target file or directory's behavior is altered, potentially becoming a symbolic link or another reparse point type.
8.  Subsequent SMB clients accessing the modified file or directory now encounter the altered behavior dictated by the reparse point, potentially leading to unauthorized access or denial-of-service conditions.

## Impact

Successful exploitation of CVE-2026-1933 allows an authenticated attacker to modify the behavior of files and directories within a Samba share, even if the share is configured as read-only. This can lead to data corruption, unauthorized access, or denial-of-service. While the specific number of affected installations is unknown, any organization using Samba with read-only shares and NTFS-style reparse points may be vulnerable. The impact can range from minor inconvenience to significant disruption of file services, depending on the types of files and directories affected.

## Recommendation

*   Apply the appropriate patches or updates provided by Samba to address CVE-2026-1933 as soon as they are available.
*   Review Samba share configurations to ensure that users with write access to the underlying filesystem are appropriately restricted at the SMB layer.
*   Monitor Samba logs for suspicious activity related to reparse point creation or modification.
*   Deploy the Sigma rule `Detect Samba Reparse Point Manipulation on Read-Only Shares` to detect potential exploitation attempts.
*   Implement file integrity monitoring on critical Samba shares to detect unauthorized changes to file metadata.
