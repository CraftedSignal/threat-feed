---
brief_id: brief-2026-12-31-qt-ipv6-tls-bypass
event_id: brief-2026-12-31-qt-ipv6-tls-bypass
revision: 1
activity_at: "2026-12-31T23:49:08Z"
title: 'Qt: TLS certificate validation bypass for IPv6 addresses'
slug: 2026-12-qt-ipv6-tls-bypass
description: Qt framework versions 5.9 through 6.12.1 are vulnerable to a TLS certificate check bypass when connecting to IPv6 addresses.
date: "2026-12-31T23:49:08Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: D
  credibility: "3"
  rating: D3
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:qt:qt:5.9:*:*:*:*:*:*:*
  - cpe:2.3:a:qt:qt:6.12.1:*:*:*:*:*:*:*
products:
  - Qt
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1557
    technique_name: Adversary-in-the-Middle
    evidence: In a test with my own CA, Nextcloud's nextcloudcmd sent its user name and password to such a server.
references:
  - https://seclists.org/oss-sec/2026/q4/1425
action_plan:
  hunt_leads:
    - lead: Identify outbound network connections initiated by Qt-based applications that target IPv6 addresses, then correlate these connections with TLS handshake events where the server certificate Subject CN matches the destination IPv6 address, indicating a potential successful bypass of hostname validation.
      technique_id: T1557
      data_needed:
        - Network connection logs
        - TLS/SSL session metadata
        - Process execution metadata
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: In a test with my own CA, Nextcloud's nextcloudcmd sent its user name and password to such a server. The name check of Qt 6.12.1 accepts all three for ::1 and every other IPv6 address I tried.
---

## Overview
Qt framework versions 5.9 to 6.12.1 contain a vulnerability where TLS certificate hostname verification can be bypassed when connecting to an IPv6 address. The issue occurs because `QUrl::toAce()` converts IPv6 addresses into an empty string, causing `isMatchingHostname()` in `qsslsocket.cpp` to incorrectly equate the target address with certificate Common Name (CN) fields containing IPv6 addresses.

## Attack Chain
An attacker on the network path can pose as a server by presenting a certificate containing an IPv6 address in the CN field. Testing demonstrated that a vulnerable Qt-based application may trust such a certificate, allowing for the interception of sensitive data.

## Impact
Successful exploitation allows an adversary to perform an adversary-in-the-middle attack, potentially leading to the interception of credentials or other sensitive information transmitted over the network.

## Recommendation
There is no official vendor fix available as of December 31, 2026. A patch was provided by the researcher.
