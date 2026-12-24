---
brief_id: brief-2026-12-21-randreaper-wiper
event_id: brief-2026-12-21-randreaper-wiper
revision: 1
activity_at: "2026-12-21T18:01:04Z"
title: RandReaper UEFI wiper discovered in attacks on Israeli firm
slug: 2026-12-randreaper-wiper
description: In March 2026, the Rusty Boots actor deployed a Rust-based UEFI wiper, RandReaper, against an Israeli construction and device manufacturing company.
date: "2026-12-21T18:01:04Z"
type: threat
types:
  - threat
severities:
  - high
actors:
  - Rusty Boots
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1542.003
    technique_name: Bootkit
    evidence: On UEFI systems, the RandReaper installer attempts to replace /EFI/Boot/bootx64.efi and /EFI/Microsoft/Boot/bootmgfw.efi on the EFI System Partition with the UEFI wiper so that it executes during boot.
    confidence_band: high
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1082
    technique_name: System Information Discovery
    evidence: The installer calls GetFirmwareType to determine whether the system uses UEFI or legacy BIOS and, then selects the corresponding wiping method.
    confidence_band: high
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1120
    technique_name: Peripheral Device Discovery
    evidence: The RandReaper UEFI wiper identifies block devices that implement EFI_BLOCK_IO_PROTOCOL, including fixed and removable drives, before overwriting them.
    confidence_band: high
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1491.001
    technique_name: Internal Defacement
    evidence: The installer drops an image to %TEMP%\received_file.png and sets it as the desktop wallpaper.
    confidence_band: high
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1561.001
    technique_name: Disk Content Wipe
    evidence: The UEFI component overwrites all fixed and removable block devices with pseudorandom data generated using RDRAND.
    confidence_band: high
references:
  - https://www.eset.com/blog/en/research/randreaper-uefi-wiper-targets-israeli-company/
iocs:
  - type: hash_sha1
    value: EED5DD20BA44C51D284A76604C30A731B0907B01
  - type: hash_sha1
    value: F0900A55ABBC0CEACA9954127BC3BA60309AD3C6
ioc_counts:
  hash_sha1: 2
action_plan:
  hunt_leads:
    - lead: Monitor for file write operations targeting the EFI system partition, specifically files named 'bootx64.efi' or 'bootmgfw.efi' located within /EFI/Boot/ or /EFI/Microsoft/Boot/ directories.
      technique_id: T1542.003
      data_needed:
        - File system telemetry
        - EDR file modification events
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: On UEFI systems, the RandReaper installer attempts to replace /EFI/Boot/bootx64.efi and /EFI/Microsoft/Boot/bootmgfw.efi on the EFI System Partition with the UEFI wiper so that it executes during boot.
    - lead: Monitor for processes executing GetFirmwareType API calls, specifically looking for binaries named 'Outlook_Installer.exe' or binaries exhibiting suspicious behavior followed by calls to determine system firmware configuration.
      technique_id: T1082
      data_needed:
        - API call logging
        - Process execution logs
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: The installer calls GetFirmwareType to determine whether the system uses UEFI or legacy BIOS and, then selects the corresponding wiping method.
    - lead: Search for EFI applications or utilities that interface with EFI_BLOCK_IO_PROTOCOL to enumerate storage devices. Additionally, monitor for unexpected raw disk access attempts targeting \\.\PhysicalDrive0.
      technique_id: T1120
      data_needed:
        - EFI environment telemetry
        - EDR raw disk access events
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The RandReaper UEFI wiper identifies block devices that implement EFI_BLOCK_IO_PROTOCOL, including fixed and removable drives, before overwriting them.
    - lead: Monitor for unauthorized modification of desktop wallpaper settings via Registry keys (e.g., Control Panel\Desktop\Wallpaper) accompanied by the dropping of image files into the %TEMP% directory.
      technique_id: T1491.001
      data_needed:
        - Registry modification events
        - File system telemetry
      priority: low
      confidence: high
      disposition: convert_to_detection
      evidence: The installer drops an image to %TEMP%\received_file.png and sets it as the desktop wallpaper.
    - lead: Search for mass write operations to fixed and removable block devices, particularly those involving low-level disk access patterns or the usage of RDRAND instructions within boot-time code.
      technique_id: T1561.001
      data_needed:
        - Disk I/O telemetry
        - Endpoint security alert logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The UEFI component overwrites all fixed and removable block devices with pseudorandom data generated using RDRAND. On legacy BIOS machines, the installer overwrites \\.\PhysicalDrive0 with zeros.
---

## Overview
In March 2026, a construction and device manufacturing company in Israel was targeted with a new Rust-based UEFI data-wiping malware named RandReaper. The wiper, along with a deployment installer, was used in a destructive attack with the goal of rendering systems inoperable.

## Attack Chain
- The installer (Outlook_Installer.exe) identifies the firmware type (UEFI or legacy BIOS) using the GetFirmwareType API.
- On legacy BIOS machines, the installer overwrites \\.\PhysicalDrive0 with zeros and replaces the Master Boot Record (MBR) with a destructive message.
- On UEFI systems, the installer attempts to replace /EFI/Boot/bootx64.efi and /EFI/Microsoft/Boot/bootmgfw.efi on the EFI System Partition to execute the wiper during boot. ESET research indicates the installer experienced handle manipulation issues, resulting in the failure of automated deployment to these partitions.
- The UEFI wiper uses the RDRAND instruction to overwrite block devices with pseudorandom data and displays fake CHKDSK messages.

## Impact
Targeted systems are rendered inoperable through the destruction of stored data on fixed and removable disk drives.

## Recommendation
- Enable UEFI Secure Boot.
- Monitor for unauthorized changes to the boot chain and EFI System Partition.
- Apply firmware updates and retire hardware that no longer receives vendor support.
