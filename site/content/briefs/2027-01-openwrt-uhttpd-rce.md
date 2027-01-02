---
brief_id: brief-2027-01-02-openwrt-uhttpd-rce
event_id: brief-2027-01-02-openwrt-uhttpd-rce
revision: 1
activity_at: "2027-01-02T08:18:09Z"
title: 'OpenWrt uhttpd: Pre-authentication root command execution vulnerability'
slug: 2027-01-openwrt-uhttpd-rce
description: A critical pre-authentication memory corruption flaw in OpenWrt's uhttpd web server component allows unauthenticated attackers with network access to the web interface to execute arbitrary commands as root.
date: "2027-01-02T08:18:09Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: not_observed
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Checked against source material for version constraints, vulnerability mechanics, and remediation steps.
tags:
  - router-security
  - firmware-security
  - linux
  - remote-code-execution
  - memory-corruption
vendors:
  - OpenWrt
products:
  - OpenWrt
  - uhttpd-mod-ubus (all releases shipping the module)
product_versions:
  - product: OpenWrt
    range: < 25.12.7
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: The flaw is in uhttpd, the web server enabled by default alongside LuCI, the browser interface for managing OpenWrt routers.
    confidence_band: high
references:
  - https://thehackernews.com/2026/12/openwrt-patches-13-year-old-router-web.html
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - Network Administrators
    - SOC
  immediate_actions:
    - action: Upgrade OpenWrt to version 25.12.7 or later across all managed router devices.
      owner: IT Operations
      due: 24h
      evidence: OpenWrt released version 25.12.7 this week to fix a critical flaw that lets anyone able to reach a router's web interface run commands as root without logging in.
    - action: Apply firewall rules or bind uhttpd to management addresses to restrict web interface access if immediate patching is not possible.
      owner: Network Administrators
      due: 24h
      evidence: 'If you cannot upgrade yet, follow the advisory''s workarounds: allow access to the web interface only from trusted devices or networks, with firewall rules or by binding the service to a management address.'
  hunt_leads:
    - lead: Hunt for anomalous or repeated list requests targeting the /ubus endpoint on router web interfaces prior to user authentication.
      technique_id: T1190
      data_needed:
        - uhttpd access logs
        - HTTP request logs
        - Web server error logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The vulnerable code handles a list request on the /ubus endpoint before login, and a request that references the same object path multiple times causes the response to grow until it reaches a 16 MiB size limit.
  mitigation_plan:
    - priority: immediate
      action: Upgrade OpenWrt to 25.12.7 or newer, or update the uhttpd package to version 2026.11.05~93b05e0b or later.
      owner: IT Operations
      addresses: GHSA-788h-w5m4-j5xv
      evidence: The fix shipped in OpenWrt 25.12.7 and later and in snapshot builds made since November 6, according to the project's security advisory.
  gaps:
    - Lack of assigned CVE ID in the source material at publication time.
---

## Overview

OpenWrt released version 25.12.7 to address a critical pre-authentication flaw tracked as GHSA-788h-w5m4-j5xv, which carries a CVSS score of 9.8. The vulnerability resides in uhttpd, the web server enabled by default alongside LuCI on OpenWrt routers. The affected code dates back to 2013, impacting all releases shipping with uhttpd-mod-ubus. An unauthenticated attacker who can reach the router's web interface can trigger memory corruption by sending a crafted list request to the /ubus endpoint, resulting in root command execution. While default firewall rules block external internet access to the web interface, attackers on the local network or permitted networks can reach the service. OpenWrt 24.10 and older releases have no fixed version of their own, as 24.10 reached end of life in September and no longer receives security fixes, requiring users to move to 25.12. In addition to the root-execution flaw, the same update patches a denial of service rated 7.5 and a memory over-read rated 3.7 in uhttpd.

## Attack Chain

- An unauthenticated attacker sends a crafted list request referencing the same object path multiple times to the /ubus endpoint on the router's web interface.
- The vulnerable uhttpd code handles the list request before login, causing the response to grow until it reaches a 16 MiB size limit without checking whether adding another nested section failed.
- Closing the failed section writes outside the buffer and corrupts memory, leading to root command execution on vulnerable builds.

## Impact

Unauthenticated attackers able to reach the router web interface can achieve remote code execution with root privileges, or alternatively cause the web server to crash and block LuCI and other script handlers.

## Recommendation

- Upgrade OpenWrt to version 25.12.7 or later for your exact device through the official firmware selector or downloads page.
- For users building images or updating packages separately, update the uhttpd package to version 2026.11.05~93b05e0b or newer.
- If upgrading immediately is not possible, restrict access to the web interface to trusted devices or networks using firewall rules, or bind the service to a management address.
- Stop and disable uhttpd where the web interface is not required, managing the router over SSH instead.
