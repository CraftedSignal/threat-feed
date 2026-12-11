---
brief_id: brief-2026-12-01-macos-doh-untrusted-binary
event_id: brief-2026-12-01-macos-doh-untrusted-binary
revision: 1
activity_at: "2026-12-01T09:22:08Z"
title: DNS over HTTPS via Unsigned or Untrusted Binary on macOS
slug: 2026-12-macos-doh-untrusted-binary
description: This detection rule identifies connection attempts from unsigned or untrusted macOS processes in staging directories to known public DNS-over-HTTPS (DoH) resolvers.
date: "2026-12-01T09:22:08Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
tags:
  - macos
  - command-and-control
  - endpoint
affected_os:
  - macos
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071
    technique_name: Application Layer Protocol
    subtechnique_id: T1071.004
    subtechnique_name: DNS
    evidence: Adversaries may use DNS over HTTPS (DoH) to bypass the system resolver and obscure DNS queries associated with command-and-control.
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1572
    technique_name: Protocol Tunneling
    evidence: Adversaries may use DNS over HTTPS (DoH) to bypass the system resolver and obscure DNS queries associated with command-and-control.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/command_and_control_dns_over_https_via_unsigned_or_untrusted_binary.toml
  - https://blog.netlab.360.com/an-analysis-of-godlua-backdoor-en/
  - https://github.com/SpiderLabs/DoHC2
rules:
  - title: DNS over HTTPS via Unsigned or Untrusted Binary
    description: Identifies connection attempts from unsigned or untrusted macOS processes to known public DNS-over-HTTPS (DoH) resolver IP addresses on port 443.
    platform: sigma
    severity: medium
    tactics:
      - command_and_control
    techniques:
      - T1071
      - T1071.004
      - T1572
    data_sources:
      - network_connection
      - macos
rules_count: 1
---

## Overview
This rule identifies connection attempts from unsigned or untrusted macOS processes originating from common staging or user-writable directories to known public DNS resolver IPv4 addresses over port 443. Adversaries may use DNS over HTTPS (DoH) to bypass the system resolver and mask command-and-control activity. Note that because this rule evaluates connection-attempt metadata, alerts may represent blocked or unsuccessful connections and do not confirm active DoH traffic.

## Attack Chain
Adversaries may execute unsigned or untrusted Mach-O binaries from staging directories (e.g., /tmp, /Users/Shared, ~/Library/Application Support) that connect directly to known public DoH resolvers to evade system DNS monitoring.

## Impact
Attackers can potentially obscure DNS queries associated with command-and-control by bypassing the system resolver.

## Recommendation
- Terminate the unsigned process and quarantine the executable from the staging directory.
- Block further execution of that specific file hash.
- Review the host for persistence mechanisms, such as new LaunchAgents, LaunchDaemons, or login items.
- Use hash-specific exceptions to avoid false positives from benign developer tools.
