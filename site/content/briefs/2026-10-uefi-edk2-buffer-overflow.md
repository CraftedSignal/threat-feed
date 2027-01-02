---
brief_id: brief-2026-10-27-uefi-edk2-buffer-overflow
event_id: brief-2026-10-27-uefi-edk2-buffer-overflow
revision: 5
activity_at: "2027-01-02T07:27:17Z"
revision_history:
  - revision: 2
    at: "2026-10-28T03:18:17Z"
    checksum: sha256:a591440f54421b0794e0b3fc126b32dec596f26fe8194db6223d93c7fbe38f50
    summary: new product
    changed_fields:
      - affected_products
      - claim_state
      - lastmod
      - references
      - updates
    source_urls:
      - https://pwn.watch/i/edk2-pxe-icmp-preboot-rce-cve-2026-97631
  - revision: 3
    at: "2026-10-28T16:05:31Z"
    checksum: sha256:18c2ddc78646d8299606d6c0dbec0cef622c0267bcc94c5add6cacb7cb8ebf44
    summary: poc_available
    changed_fields:
      - claim_state
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=81D18FB6-2F82-55C7-8F2E-F4A959DB0D12&utm_source=rss&utm_medium=rss
  - revision: 4
    at: "2027-01-02T07:27:17Z"
    checksum: sha256:e9a0ccd3ec2df1f631b0e3b2606fe6c4c8a62a05713bd5392b84921d9aacba9a
    summary: new product
    changed_fields:
      - affected_products
      - cve_verification
      - cves
      - lastmod
      - priority_score
      - references
      - updates
    source_urls:
      - https://thehackernews.com/2026/12/google-and-anthropic-ai-found-18-year.html
  - revision: 5
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:3ed65b0ae277afa7aeeb2ed73cacd213da3982182b9032a5ee63553f5a2af83b
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'TianoCore EDK II: ICMP-based buffer overflow in PXE Base Code driver (CVE-2026-97631)'
slug: 2026-10-uefi-edk2-buffer-overflow
description: A critical 16-year-old memory corruption flaw (CVE-2026-97631) in the EDK II PXE-Base Code driver allows attackers on the local network to execute arbitrary code with Ring 0 privileges during the early boot sequence.
date: "2026-10-27T20:59:50Z"
lastmod: "2027-01-02T07:26:22Z"
type: advisory
claim_state: verified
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
  likelihood: likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:tianocore:edk_ii:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=81D18FB6-2F82-55C7-8F2E-F4A959DB0D12&utm_source=rss&utm_medium=rss
tags:
  - vulnerability
  - firmware
  - edk2
  - uefi
  - pxe
vendors:
  - AMI
  - Insyde
  - Microsoft
  - Phoenix
products:
  - EDK II
  - EDK II (<= edk2-stable202608)
  - Project Mu
  - TianoCore EDK II
product_versions:
  - product: Project Mu
    range: <= 2026-10-27
  - product: TianoCore EDK II
    range: <= 2026-10-27
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: The IUEFI module running on the CPU then becomes corrupted... executes the malicious code on the CPU in its UEFI firmware environment.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1542
    technique_name: Pre-OS Boot
    subtechnique_id: T1542.001
    subtechnique_name: System Firmware
    evidence: The code runs in ring 0, a CPU’s most privileged execution level. Because exploits bypass attestation processes... they present a key opportunity for elevating limited privileges.
    confidence_band: high
cve_verification:
  CVE-2026-97631:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T07:26:22.872895365Z
cves:
  - id: CVE-2026-97631
    epss: 0.0176
    kev_status: "false"
references:
  - https://arstechnica.com/security/2026/10/code-execution-flaw-in-uefi-firmware-threatens-most-servers-on-planet-earth/
  - https://pwn.watch/i/edk2-pxe-icmp-preboot-rce-cve-2026-97631
  - https://github.com/tianocore/edk2/security/advisories/GHSA-99cj-7hg9-mp4m
  - https://nvd.nist.gov/vuln/detail/CVE-2026-97631
  - https://github.com/tianocore/edk2/pull/13302
  - https://security-tracker.debian.org/tracker/CVE-2026-97631
  - https://access.redhat.com/security/cve/CVE-2026-97631
  - https://sploitus.com/exploit?id=81D18FB6-2F82-55C7-8F2E-F4A959DB0D12&utm_source=rss&utm_medium=rss
  - https://status.hetzner.com/incident/54493dac-b3a2-44f0-8d8b-6de8b25d8f17
  - https://thehackernews.com/2026/12/google-and-anthropic-ai-found-18-year.html
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Security Engineering
  immediate_actions:
    - action: Inventory server and workstation assets that have PXE boot enabled in UEFI/BIOS settings.
      owner: IT Operations
      due: 48h
      evidence: CVE-2026-97631 is a 16-year-old buffer overflow in the PXE-Base Code driver.
  hunt_leads:
    - lead: Monitor network traffic for anomalous ICMP error packets originating from unauthorized internal hosts during device boot sequences.
      technique_id: T1542.001
      data_needed:
        - Network IDS/IPS logs capturing ICMP traffic
        - Flow logs from internal subnets hosting server boot environments
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: During this process - known as the pre-execution environment boot - the driver uses a network listener to monitor for ICMP errors.
  mitigation_plan:
    - priority: immediate
      action: Disable PXE network boot on all production systems where not required for deployment.
      owner: IT Operations
      addresses: CVE-2026-97631
      evidence: It applies only to organizations with machines that boot from local networks.
    - priority: short_term
      action: Apply BIOS/UEFI firmware updates from manufacturers once released.
      owner: IT Operations
      addresses: CVE-2026-97631
      evidence: It will require deploying a BIOS/UEFI update.
updates:
  - at: "2026-10-28T03:17:38Z"
    level: L1
    summary: new product
    sources:
      - pwn-watch
    source_urls:
      - https://pwn.watch/i/edk2-pxe-icmp-preboot-rce-cve-2026-97631
  - at: "2026-10-28T16:04:28Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=81D18FB6-2F82-55C7-8F2E-F4A959DB0D12&utm_source=rss&utm_medium=rss
  - at: "2027-01-02T07:26:22Z"
    level: L1
    summary: new product
    sources:
      - the-hacker-news
    source_urls:
      - https://thehackernews.com/2026/12/google-and-anthropic-ai-found-18-year.html
---

## Overview

CVE-2026-97631 is a memory-corruption vulnerability in the PXE-Base Code driver (NetworkPkg/UefiPxeBcDxe) of the open-source TianoCore EDK II reference implementation. The vulnerability stems from an incorrect bounds check in the ICMP error handling logic, where the driver fails to restrict the copy of ICMP error messages to a fixed 504-byte buffer. An attacker with local network access can send a malicious, oversized ICMP error packet during a PXE network boot sequence to overwrite adjacent memory, allowing execution of code in the UEFI environment (Ring 0). Exploitation can bypass Secure Boot and TPM attestation, as the code runs before these security mechanisms are initialized. 

## Impact

Successful exploitation enables arbitrary code execution at the UEFI firmware level (Ring 0), bypassing Secure Boot and TPM protections. While the initial payload lacks persistence, it can be used to install secondary payloads that reside in the firmware environment. Impact is limited to devices configured to boot from a network using EDK II-based firmware.

## Recommendation

- Identify systems within the environment that utilize PXE network booting for OS deployment or maintenance.
- Contact hardware vendors (OEMs) and server manufacturers to obtain and deploy BIOS/UEFI firmware updates that patch CVE-2026-97631.
- Disable network boot (PXE) functionality on systems where it is not required for daily operations to reduce the attack surface.
- Implement network segmentation to restrict access to PXE infrastructure, ensuring only authorized deployment servers can communicate with target endpoints.
