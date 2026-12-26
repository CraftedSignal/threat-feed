---
brief_id: brief-2026-12-26-webrtc-skimmer
event_id: brief-2026-12-26-webrtc-skimmer
revision: 1
activity_at: "2026-12-26T07:48:06Z"
title: WebRTC Skimming Attacks Targeting E-commerce Platforms
slug: 2026-12-webrtc-skimmer
description: Threat actors are compromising third-party scripts and CDNs to deploy skimmers that use WebRTC and WebSockets to exfiltrate payment data.
date: "2026-12-26T07:48:06Z"
type: threat
types:
  - threat
severities:
  - high
actors:
  - KghRtc
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://thehackernews.com/2026/12/webrtc-skimmer-may-have-stolen-32000.html
  observed_at: "2026-12-26T07:48:06Z"
  confidence: high
source_assessment:
  reliability: D
  credibility: "2"
  rating: D2
  likelihood: likely
tags:
  - e-commerce
  - skimmer
  - supply-chain-attack
  - web-security
  - webrtc
vendors:
  - Electrolux
  - Supré
products:
  - shop.aegaustralia.com.au
  - shop.beefeaterbbq.com.au
  - shop.electrolux.com.au
  - shop.uniluxaccessories.com.au
  - shop.westinghouse.com.au
  - Supré checkout page
references:
  - https://thehackernews.com/2026/12/webrtc-skimmer-may-have-stolen-32000.html
---

## Overview
Threat actors tracked as KghRtc (also known as QuickFetch) and separate operators utilizing the RTCGnaw skimmer have been targeting online retailers by compromising third-party dependencies. These attacks do not compromise the target websites directly but instead modify scripts hosted by services such as accessibility widgets, ad and analytics tags, and open-source CDNs. The skimmers leverage the browser's WebRTC feature or WebSockets to exfiltrate payment information, allowing the stolen data to bypass standard web logs.

## Attack Chain
Attackers inject malicious loader scripts into the website via compromised third-party dependencies. Upon reaching the checkout page, the loader initializes a WebRTC session or, if that fails, a WebSocket. The loader then pulls the primary card-stealing script and exfiltrates captured credit card and personal information back to the attacker's infrastructure via the established channel.

## Impact
Australian retailer Supré disclosed that more than 32,000 customers may have had their credit card information stolen. Additionally, five Electrolux Australia online stores were affected by an RTCGnaw-linked skimmer.

## Recommendation
- The skimmer has been removed from Supré and Electrolux websites according to the disclosed statements.
- Organizations should audit third-party scripts and dependencies integrated into checkout pages.
