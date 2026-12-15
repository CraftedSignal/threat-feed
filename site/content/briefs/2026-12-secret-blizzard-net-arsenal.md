---
brief_id: brief-2026-12-11-secret-blizzard-net-arsenal
event_id: brief-2026-12-11-secret-blizzard-net-arsenal
revision: 1
activity_at: "2026-12-11T18:30:13Z"
title: 'Secret Blizzard: ShadowWraith and FrostyMorph .NET espionage frameworks'
slug: 2026-12-secret-blizzard-net-arsenal
description: Russian state actor Secret Blizzard uses custom .NET malware, including the ShadowWraith backdoor and FrostyMorph obfuscator, to conduct intelligence collection.
date: "2026-12-11T18:30:13Z"
type: threat
types:
  - threat
severities:
  - informational
actors:
  - Turla
  - Snake
  - Venomous Bear
  - Secret Blizzard
  - Iron Hunter
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.microsoft.com/en-us/security/blog/2026/12/11/shadowwraith-frostymorph-reverse-engineering-secret-blizzards-net-arsenal/
  observed_at: "2026-12-11T18:30:13Z"
  confidence: medium
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071.001
    technique_name: Web Protocols
    evidence: The backdoor stands out from other .NET malware through its emphasis on building a robust, highly secure communication channel.
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1140
    technique_name: Deobfuscate/Decode Files or Information
    evidence: FrostyMorph (also known as K1MORPHER)... custom obfuscator.
references:
  - https://www.microsoft.com/en-us/security/blog/2026/12/11/shadowwraith-frostymorph-reverse-engineering-secret-blizzards-net-arsenal/
iocs:
  - type: hash_sha256
    value: c215f5a83d31fcf0e4c09866676c553a934c0885aed6914c41cbce9b56bc7f16
  - type: hash_sha256
    value: 2af7b513c05e76d7da5f75bb0a223c894a706c99ef2c2ddfe4eae542f95a08e0
  - type: hash_sha256
    value: dfd5cb91d06b9649d4cab500343af80ad1144a9e46641cc406f43dd169003c22
  - type: hash_sha256
    value: e1d16fb635060d23e889b0617d77f0cf06d00cc19b43a2c8b5ac53ac027ac722
  - type: url
    value: http://ai104xrppc.smartrelease.jp/wcnnp/wp-content/plugins/advanced-custom-fields-pro/acd.php
ioc_counts:
  hash_sha256: 4
  url: 1
action_plan:
  hunt_leads:
    - lead: Identify suspicious .NET application execution that leverages non-standard HTTP POST body structures (e.g., '3=<encoded_blob>', 'p=3&q=[encoded_blob]') or custom XOR-based obfuscation routines associated with Secret Blizzard's multi-layered C2 protocol.
      technique_id: T1071.001
      data_needed:
        - Network traffic logs
        - Process command line arguments
        - Endpoint payload inspection
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: ShadowWraith implements a four-layer C2 protocol, specifically utilizing HTTPS POST requests with obfuscated payloads such as '3=<encoded_blob>', 'p=3&q=[encoded_blob]', or '[action_key]=2&[data_key]=[encoded_data]'.
    - lead: Monitor for .NET assemblies that exhibit characteristics of dynamic in-memory compilation, specifically looking for code strings containing '// Refs:' or runtime invocations of System.Reflection or System.CodeDom.Compiler alongside the presence of known mangled/stripped configuration XML structures.
      technique_id: T1140
      data_needed:
        - Process memory dumps
        - Endpoint Detection and Response (EDR) telemetry
        - File creation logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: ShadowWraith uses dynamic in-memory compilation to execute operator-supplied .NET code, requiring the compilation of source strings beginning with '// Refs:'. Furthermore, the use of the custom 'FrostyMorph' obfuscator is specifically noted for increasing the complexity of analysis and detection.
---

## Overview
Secret Blizzard, a Russian state actor, employs custom .NET-based espionage frameworks to gain long-term access to target systems for intelligence collection. Current analysis details the ShadowWraith backdoor, the multi-component framework FrostyStash (also known as STOCKSTAY), and the custom obfuscator FrostyMorph (also known as K1MORPHER). ShadowWraith is a 64-bit .NET Windows executable featuring dynamic in-memory compilation and execution capabilities. Microsoft assesses with moderate confidence that the sub-cluster Storm-2453 utilizes ShadowWraith, while the Kazuar sub-cluster utilizes FrostyStash.

## Attack Chain
ShadowWraith employs a multi-layered command-and-control (C2) communication protocol involving payload assembly, RSA/AES-based general cryptography, and transport-layer XOR-based obfuscation. The malware leverages modular in-memory loading to execute operator-supplied code and maintain persistence. FrostyStash utilizes a multi-component architecture consisting of a bridge, a network component, and a system component to separate core functions and complicate analysis.

## Impact
The frameworks facilitate long-term, stealthy espionage, enabling arbitrary code execution, dynamic module management, and operator-driven tasking on target systems.

## Recommendation
Defenders should investigate and identify related activity using the provided malware behavioral analysis. Organizations are encouraged to monitor for anomalous network activity consistent with the documented C2 protocol and inspect endpoints for suspicious .NET-based artifacts.
