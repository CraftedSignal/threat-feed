---
brief_id: brief-2026-12-10-enclave-dos-ghsa-j3v4-xfqw-7r96
event_id: brief-2026-12-10-enclave-dos-ghsa-j3v4-xfqw-7r96
revision: 1
activity_at: "2026-12-10T00:39:56Z"
title: 'Agentfront Enclave: Node.js 24 host process crash (CVE-2026-129310)'
slug: 2026-12-enclave-dos-ghsa-j3v4-xfqw-7r96
description: The @enclave-vm/core package running on Node.js 24 experiences host process crashes during script execution due to a V8 13.x memory access defect.
date: "2026-12-10T00:39:56Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:agentfront:enclave_vm_core:*:*:*:*:*:*:*:*
has_poc: true
vendors:
  - Agentfront
products:
  - '@enclave-vm/core'
cves:
  - id: CVE-2026-129310
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-j3v4-xfqw-7r96
  - https://cveawg.mitre.org/api/cve/CVE-2026-129310
---

## Overview
Enclave (@enclave-vm/core) is a JavaScript sandbox for AI agent code execution. Versions 2.18.0 and earlier are affected by a vulnerability when running on Node.js 24 (which uses V8 13.x). The issue occurs because Enclave repeatedly executes `vm.Script` in fresh contexts; V8 13.x contains a defect in the entry into baseline-compiled code when reused in a new context, causing a garbage collection event during entry to read a stale register as a pointer.

## Attack Chain
An attacker capable of submitting scripts can increase the frequency of script executions, raising the probability of encountering the race condition during garbage collection and triggering the process crash.

## Impact
Successful exploitation results in a denial-of-service condition where the host process terminates with a segmentation fault (SIGSEGV). No data exposure is associated with this crash.

## Recommendation
- Upgrade @enclave-vm/core to 2.19.0 or later.
- Workaround: Run on Node.js 22, which does not contain the defective code.
- Workaround: Launch Node.js 24 with the `--no-sparkplug` flag.
