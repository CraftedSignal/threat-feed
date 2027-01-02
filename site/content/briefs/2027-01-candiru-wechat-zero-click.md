---
brief_id: brief-2027-01-02-candiru-wechat-zero-click
event_id: brief-2027-01-02-candiru-wechat-zero-click
revision: 1
activity_at: "2027-01-02T06:55:10Z"
title: 'Candiru: Zero-click exploit chain targeting WeChat Android application'
slug: 2027-01-candiru-wechat-zero-click
description: Spyware vendor Candiru developed a zero-click exploit chain named BADFRIEND targeting the Android application and servers of WeChat, enabling remote code execution via abused friend request functionality without user interaction.
date: "2027-01-02T06:55:10Z"
type: threat
types:
  - threat
severities:
  - high
actors:
  - Candiru
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Checked against source article text; all extracted details align with Citizen Lab findings and Tencent statements.
tags:
  - spyware
  - zero-click
  - mobile
  - android
  - exploit-development
vendors:
  - Tencent
products:
  - WeChat (Android)
  - Weixin (Android)
affected_os:
  - Android
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: The zero-click attack, which Citizen Lab dubbed BADFRIEND, involved a six-step exploit of vulnerabilities in WeChat's servers and Android app, including one involving a third-party software library.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1203
    technique_name: Exploitation for Client Execution
    evidence: The end result was that attackers were able to abuse the platform's friend request functionality to execute malicious code without requiring victims to click a link, open an attachment or accept a friend request.
    confidence_band: high
references:
  - https://therecord.media/spyware-maker-candiru-developed-zero-click-exploit-targeting-wechat
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
    - CTI
  immediate_actions:
    - action: Ensure all enterprise or managed mobile devices running WeChat or Weixin are updated to the patched versions released in October.
      owner: IT Operations
      due: 48h
      evidence: WeChat and its Chinese sister app Weixin... rolled out fixes for the vulnerabilities shortly after the researchers notified them at the beginning of October.
  enrichment_needed:
    - item: Specific CVE identifiers and underlying technical details for the WeChat and third-party library vulnerabilities
      owner: CTI
      reason: Required to map precise software component flaws and verify internal vulnerability management coverage.
      evidence: The report notes vulnerabilities in WeChat's servers and Android app, including a third-party library, but does not provide CVE designations.
  hunt_leads:
    - lead: Investigate managed mobile device telemetry for anomalous inbound friend request handling or unexpected execution tied to the WeChat messaging application.
      technique_id: T1203
      data_needed:
        - Mobile application audit logs
        - MDM inventory records
        - Network traffic logs associated with WeChat client endpoints
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: The zero-click attack... involved a six-step exploit of vulnerabilities in WeChat's servers and Android app... to execute malicious code without requiring victims to click a link.
  mitigation_plan:
    - priority: immediate
      action: Apply vendor-supplied patches for WeChat and Weixin on all corporate or managed Android devices.
      owner: IT Operations
      addresses: WeChat Android app and server-side components
      evidence: WeChat and its Chinese sister app Weixin... rolled out fixes for the vulnerabilities shortly after the researchers notified them at the beginning of October.
  gaps:
    - Lack of specific vendor advisories or CVE references detailing the exact functions and libraries exploited in the BADFRIEND chain.
---

## Overview

Researchers at Citizen Lab discovered that the Israeli spyware vendor Candiru developed a zero-click exploit chain, dubbed BADFRIEND, targeting WeChat's Android application and servers. The exploit leveraged a combination of vulnerabilities, including an issue in a third-party software library, to abuse the platform's friend request functionality. This allowed execution of malicious code simply by having targets open the messaging platform, without requiring victims to click a link, open an attachment, or accept a friend request. Exposed logs on a server believed to be operated by Candiru indicated testing and deployment against a small number of phone numbers in Israel, Finland, China, and Yemen, though researchers believe the server was used for development rather than active government surveillance. Tencent and WeChat rolled out fixes for the underlying vulnerabilities in early October after being notified by researchers.

## Attack Chain

- Attackers targeted WeChat's servers and Android application using a six-step exploit chain known as BADFRIEND.
- Attackers abused the platform's friend request functionality.
- Attackers chained simple individual bugs involving WeChat components and a third-party software library.
- Attackers achieved remote code execution without requiring user interaction such as clicking a link, opening an attachment, or accepting a friend request.

## Impact

Citizen Lab observed that the tool had been deployed against a small number of phone numbers in Israel, Finland, China, and Yemen, though researchers believe the server was used for development and testing. Tencent stated that the overall impact was limited and full fixes have been implemented across WeChat and Weixin.

## Recommendation

- Verify that all instances of WeChat and Weixin on Android devices are updated to the latest versions released by Tencent following the October notification.
- Inventory mobile devices within the organization running WeChat to ensure adherence to mobile application update policies.
