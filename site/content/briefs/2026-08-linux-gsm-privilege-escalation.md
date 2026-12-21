---
brief_id: brief-2026-08-linux-gsm-privilege-escalation
event_id: brief-2026-08-linux-gsm-privilege-escalation
revision: 3
activity_at: "2026-12-21T19:29:10Z"
revision_history:
  - revision: 2
    at: "2026-12-21T19:29:10Z"
    checksum: sha256:0abcd9fb9f435f29fd6cc580c32dfb6d59f8ff6d3b0775bed0d36549bdfa8e1d
    summary: added CVE-2026-64571 +2
    changed_fields:
      - action_plan
      - content
      - cpes
      - lastmod
      - priority_score
      - priority_signals
      - references
      - rules
      - summary
      - title
      - ttps
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-64572
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:51e07f310e2f5d8e4c229ed470675496574be8f6bab01abc86ed2f77e1af3199
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Linux kernel vulnerability roundup: GSM and additional kernel fixes'
slug: 2026-08-linux-gsm-privilege-escalation
description: Linux kernel advisories covering CVE-2023-6546 and four additional kernel defects; applicability and fixed builds must be checked separately for each kernel or distribution release.
date: "2026-08-07T15:16:03Z"
lastmod: "2026-12-21T19:27:11Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:o:fedoraproject:fedora:39:*:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.5:rc1:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.5:rc2:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.5:rc3:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.5:rc4:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.5:rc5:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.5:rc6:*:*:*:*:*:*
  - cpe:2.3:o:redhat:enterprise_linux:8.0:*:*:*:*:*:*:*
  - cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*
tags:
  - privilege-escalation
  - linux
  - kernel
vendors:
  - Linux
products:
  - Linux kernel
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: The primary CNA describes local privilege escalation in the GSM subsystem; no command sequence or withdrawn analytic is certified as a CVE-specific detector.
    confidence_band: high
cves:
  - id: CVE-2023-6546
    cvss: 7
    epss: 0.00767
    kev_status: unknown
  - id: CVE-2026-64577
    cvss: 7.5
    epss: 0.00576
    kev_status: "false"
  - id: CVE-2026-64572
    epss: 0.00158
    kev_status: "false"
  - id: CVE-2026-64584
    cvss: 7.8
    epss: 0.00117
    kev_status: "false"
  - id: CVE-2026-64571
    epss: 0.00156
    kev_status: unknown
references:
  - https://access.redhat.com/security/cve/cve-2023-6546
  - https://github.com/Nassim-Asrir/ZDI-24-020/
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/linux_possible_system_binary_backdoor.yml
  - https://www.cve.org/CVERecord?id=CVE-2023-6546
  - https://www.cve.org/CVERecord?id=CVE-2026-64577
  - https://www.cve.org/CVERecord?id=CVE-2026-64572
  - https://www.cve.org/CVERecord?id=CVE-2026-64584
  - https://www.cve.org/CVERecord?id=CVE-2026-64571
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Apply the distribution-supported fixed kernel builds for the applicable listed CVEs and verify the running kernel after required maintenance.
      owner: IT Operations
      due: 48h
      evidence: Use each CNA and distribution advisory for the installed release; no universal fixed build is asserted.
  hunt_leads:
    - lead: On confirmed vulnerable Linux hosts, manually review unexpected root-level process activity against approved administration. Establish the affected kernel and available audit coverage first; this is a broad privilege-escalation lead and does not attribute activity to the GSM flaw or the other kernel defects.
      technique_id: T1068
      data_needed:
        - Linux process identity and privilege-context audit records, if collected
        - Running kernel package and approved administration records
      disposition: close_gap_first
      evidence: CVE-2023-6546 is a local privilege-escalation issue in the GSM subsystem; the additional CVEs have distinct kernel component scope.
updates:
  - at: "2026-08-07T15:16:26Z"
    level: L1
    summary: OS linux
    sources:
      - splunk-escu
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/endpoint/linux_possible_system_binary_backdoor.yml
  - at: "2026-08-09T09:35:06Z"
    level: L2
    summary: added CVE-2026-64577
    sources:
      - msrc
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-64577
  - at: "2026-08-09T15:35:12Z"
    level: L2
    summary: added CVE-2026-64571 +2
    sources:
      - msrc
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-64572
---

## Overview

This threat involves a local privilege escalation vulnerability in the Linux kernel, specifically within the GSM 0710 tty multiplexor module (n_gsm). The vulnerability, tracked as CVE-2023-6546, arises from a race condition triggered when two threads execute the GSMIOC_SETCONF ioctl on the same tty file descriptor while the gsm line discipline is active. An unprivileged local attacker can leverage this race condition to gain root privileges. The primary record does not establish a module-unload or shell-command sequence as a validated detector.

## Supported threat scope

CVE-2023-6546 supports a local privilege-escalation risk in the GSM subsystem. The cited primary record does not establish unloading n_gsm followed by a shell command as a required or validated detection sequence. Module or process activity alone is insufficient to attribute this CVE.

## Impact

Successful exploitation results in full local privilege escalation, allowing an unprivileged attacker to obtain root-level access on the affected system. This compromise permits the attacker to bypass access controls, install persistence mechanisms, exfiltrate sensitive data, or deploy further malicious payloads.

## Recommendation

Apply the distribution-supported kernel security updates for the applicable listed CVEs, using the individual CNA and distribution vendor advisories. For CVE-2023-6546 use the Red Hat or other distribution advisory for the installed release; for the four separate kernel defects follow their own fixed-branch records. After required maintenance, verify that the running kernel and installed package correspond to the vendor-fixed build. The withdrawn process rule is not a validated CVE-specific detector.

## Additional kernel scope

The additional structured subjects are separate Linux kernel defects: CVE-2026-64577 (GTP), CVE-2026-64572 (IPv4 FIB), CVE-2026-64584 (USB MIDI gadget), and CVE-2026-64571 (p54 Wi-Fi). They are not Microsoft vulnerabilities and are not established as variants of the GSM race condition. Linux, Fedora and Red Hat applicability entries must be evaluated against the particular kernel and distribution advisory; a vendor-family label does not mean every listed CVE affects every distribution build.
