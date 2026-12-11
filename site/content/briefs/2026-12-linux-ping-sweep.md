---
brief_id: brief-2026-12-11-linux-ping-sweep
event_id: brief-2026-12-11-linux-ping-sweep
revision: 1
activity_at: "2026-12-11T12:38:01Z"
title: 'Linux: Potential Network Scan Executed From Host'
slug: 2026-12-linux-ping-sweep
description: This threshold rule monitors for the rapid execution of Linux utilities capable of network reconnaissance, such as ping, netcat, or socat.
date: "2026-12-11T12:38:01Z"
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
  - discovery
  - threat-detection
  - linux
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1018
    technique_name: Remote System Discovery
    evidence: Adversaries may leverage built-in tools such as ping, netcat or socat to execute ping sweeps across the network while attempting to evade detection or due to the lack of network mapping tools available on the compromised host.
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1046
    technique_name: Network Service Discovery
    evidence: Adversaries may leverage built-in tools such as ping, netcat or socat to execute ping sweeps across the network while attempting to evade detection or due to the lack of network mapping tools available on the compromised host.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/discovery_ping_sweep_detected.toml
rules:
  - title: Potential Network Scan Executed From Host
    description: Monitors for the rapid execution of network utilities such as ping, nping, hping, hping2, hping3, nc, ncat, netcat, and socat.
    platform: sigma
    severity: medium
    tactics:
      - discovery
    techniques:
      - T1018
      - T1046
    data_sources:
      - process_creation
      - linux
rules_count: 1
---

## Overview

Adversaries may use built-in Linux utilities to execute ping sweeps and identify network services, particularly when dedicated scanning tools are unavailable. This detection rule monitors for the rapid execution of utilities including ping, nping, hping, hping2, hping3, nc, ncat, netcat, and socat to identify potential reconnaissance activity.

## Attack Chain

Adversaries use built-in tools such as ping, netcat, or socat to execute ping sweeps across the network while attempting to evade detection or due to the lack of network mapping tools available on the compromised host.

## Impact

Misuse of diagnostic utilities for network scanning can identify reachable hosts and services, serving as a precursor to further exploitation.

## Recommendation

Investigate process initiation events, associated user accounts, and command-line arguments to distinguish between unauthorized reconnaissance and legitimate administrative or maintenance activity. Create exceptions for known administrative accounts, scheduled tasks, and automated health-check scripts to reduce false positives.
