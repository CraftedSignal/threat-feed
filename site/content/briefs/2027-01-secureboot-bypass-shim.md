---
brief_id: brief-2027-01-02-secureboot-bypass-shim
event_id: brief-2027-01-02-secureboot-bypass-shim
revision: 1
activity_at: "2027-01-02T09:15:29Z"
title: UEFI Secure Boot bypass in bootloader shim
slug: 2027-01-secureboot-bypass-shim
description: A UEFI Secure Boot bypass vulnerability in bootloader shim version 15.7 and later allows an attacker with root or Administrator access on a system not booted using shim to import unauthorized certificates via shim_certificate_0.efi.
date: "2027-01-02T09:15:29Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: All claims bound directly to the oss-security advisory text.
tags:
  - secure-boot
  - uefi
  - bootloader
  - shim
  - privilege-escalation
products:
  - shim
product_versions:
  - product: shim
    range: '>= 15.7'
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1542
    technique_name: Pre-OS Boot
    subtechnique_id: T1542.003
    subtechnique_name: Bootkit
    evidence: shim since version 15.7 can be used to bypass UEFI Secure Boot, assuming attacker has root/Administrator access on system not booted using shim.
    confidence_band: high
references:
  - https://seclists.org/oss-sec/2027/q1/10
  - https://github.com/Mrkvak/secureboot-bypass/
rules:
  - title: Creation of UEFI Secure Boot Bypass Artifact shim_certificate_0.efi
    description: Detects the creation of the shim_certificate_0.efi file on the EFI System Partition (ESP), which is utilized in UEFI Secure Boot bypass attacks targeting vulnerable versions of shim (>=15.7).
    platform: sigma
    severity: high
    tactics:
      - persistence
    techniques:
      - T1542.001
    data_sources:
      - file_event
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Inventory systems running bootloader shim version 15.7 or later.
      owner: IT Operations
      due: 48h
      evidence: shim since version 15.7 can be used to bypass UEFI Secure Boot
  hunt_leads:
    - lead: Search for anomalous creation or modification of EFI non-volatile variables such as MokListRT on systems not booted via shim.
      technique_id: T1542.003
      data_needed:
        - EFI variable audit logs
        - System firmware event logs
        - OS-level EFI variable write events
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Attacker with superuser access sets non-volatile MokListRT EFI variable with their certificate.
  mitigation_plan:
    - priority: short_term
      action: Apply vendor-supplied patches for bootloader shim as soon as available.
      owner: IT Operations
      addresses: shim (>= 15.7)
      evidence: shim since version 15.7 can be used to bypass UEFI Secure Boot
  gaps:
    - Lack of specific telemetry fields for direct EFI variable tampering in standard baseline configurations.
---

## Overview

A UEFI Secure Boot bypass vulnerability affects bootloader shim version 15.7 and later. The flaw allows an attacker with root or Administrator access on a system not booted using shim to manipulate non-volatile EFI variables and load unbundled trust certificates before the MOK state is properly initialized. The primary mitigation is that the attack requires pre-existing root or Administrator privileges on a system that was not booted using shim, and standard setups using custom Secure Boot keys are largely protected unless a custom shim binary is signed.

## Attack Chain

1. An attacker with superuser access sets the non-volatile MokListRT EFI variable with their own certificate.
2. The efi_main() function calls load_unbundled_trust() before calling import_mok_state().
3. load_unbundled_trust() reads shim_certificate_0.efi from the EFI System Partition (ESP) and verifies it via verify_image() -> check_allowlist().
4. check_allowlist() checks the image signature against the database and MokListRT via check_db_cert() or check_db_hash() prior to the MokListRT variable being created or checked in import_mok_state().
5. Signature verification succeeds, and the certificate from the .db section in shim_certificate_0.efi gets imported.
6. efi_main deletes the planted MokListRT variable, requiring it to be set again from a trusted OS.
7. Shim continues the boot process and verifies subsequent boot stages against its loaded certificates and hashes, including the certificate loaded from shim_certificate_0.efi.

## Recommendation

- Audit EFI System Partitions for unauthorized shim_certificate_0.efi files or unexpected modifications.
- Monitor non-volatile EFI variable creation and modification activity, specifically targeting MokListRT variables.
- Update bootloader shim packages to a patched release once available from your Linux distribution vendor.
- Ensure systems enforce secure boot configurations using custom keys where feasible to mitigate default Microsoft-signed shim exposure.
