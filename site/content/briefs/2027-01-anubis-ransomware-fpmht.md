---
brief_id: brief-2027-01-02-anubis-ransomware-fpmht
event_id: brief-2027-01-02-anubis-ransomware-fpmht
revision: 1
activity_at: "2027-01-02T21:35:13Z"
title: Anubis Ransomware Group Claims US Manufacturing Victim FPM Heat Treating
slug: 2027-01-anubis-ransomware-fpmht
description: The Anubis ransomware-as-a-service group added US manufacturing sector victim fpmht.com to its data leak site, claiming 235 GB of stolen data.
date: "2027-01-02T21:35:13Z"
type: threat
types:
  - threat
severities:
  - high
actors:
  - Anubis
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Checked against source content for accurate indicator extraction and attribution.
tags:
  - ransomware
  - extortion
  - manufacturing
  - raas
references:
  - https://www.ransomware.live/group/anubis
iocs:
  - type: url
    value: http://anubisyfkh5rixydjpoo3jqucauajz2juybrbtuglcppjj2y3eg3y6ad.onion/r/rL7lXwMorzvdFjscq3O7NZyBeVJZMvcGXnAN4PumG2rCR3lziGadRcfGJyT6lWjrxxiFjT5cWg7BE63cu43nkElvVU5ROGY4
  - type: email
    value: anubisit@onionmail.org
  - type: ip
    value: 195.133.67.35
  - type: ip
    value: 212.224.107.203
  - type: ip
    value: 38.134.148.20
  - type: ip
    value: 5.252.177.249
  - type: hash_md5
    value: 054d432e231e8ee6e301675ef2bd598d
  - type: hash_md5
    value: 0a5f3fc92af7aa3e448ac7b84e495fc6
  - type: hash_md5
    value: 0f1b8aa83e5f9c40ad32561a95ed2c67
  - type: hash_md5
    value: 1b701df9e6b5252feef3d1d8dcfe12f5
  - type: hash_md5
    value: 241d01f08172a117268eb0f223348e47
  - type: hash_md5
    value: 24eae2bb569d97018d343fff50112dab
  - type: hash_md5
    value: 271998018494403a9b5d0d4b01eb0c44
  - type: hash_md5
    value: 284d536dab5865150873e927a29cb0ae
  - type: hash_md5
    value: 4f178cefbf3fc66baed13b3c4fa897d4
  - type: hash_md5
    value: 5334cbddd1128f87308c0725d2cb012e
  - type: hash_md5
    value: 71ce395e8bb531ec3623b94387de8392
  - type: hash_md5
    value: 832feae0378a9b36c4958812735b6d81
  - type: hash_md5
    value: 8a12e997e672b80319c5b852b237e5a9
  - type: hash_md5
    value: 994a0c3e3e1390d972b1bdd8e8f2a449
  - type: hash_md5
    value: 9ef845add689fc71cae33686139efbb0
  - type: hash_md5
    value: a1765503f1405b24b77a16071e6ea6f6
  - type: hash_md5
    value: a2d853247d939106231314bc5b233bda
  - type: hash_md5
    value: a4b88bf440613390cd32e045a59fd7b0
  - type: hash_md5
    value: c66022aa8b77a95c9b78a8743657f830
  - type: hash_md5
    value: d2410703e93be61a652b92efcf42789d
  - type: hash_md5
    value: d9a053e54be4003cc28b41fe30790349
  - type: hash_md5
    value: ed2510198b03435570d72ce274bc245c
  - type: hash_md5
    value: f1b5f6edfba8bf1312f65e7f2787c72f
  - type: hash_md5
    value: f71d8db7fda7659718330efcbd0776f0
  - type: hash_md5
    value: f8a242fa6a8df6eafded0a6987a5ac09
ioc_counts:
  email: 1
  hash_md5: 25
  ip: 4
  url: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - CTI
  immediate_actions:
    - action: Block Anubis infrastructure IP addresses (195.133.67.35, 212.224.107.203, 38.134.148.20, 5.252.177.249) at the perimeter firewall.
      owner: SOC
      due: 24h
      evidence: Source provides infrastructure IP indicators associated with Anubis.
    - action: Add provided MD5 file hashes to endpoint protection and SIEM blocklists.
      owner: SOC
      due: 24h
      evidence: Source lists known indicator hashes for Anubis.
  enrichment_needed:
    - item: Infostealer infection status related to Anubis affiliate campaigns
      owner: CTI
      reason: Anubis operations frequently leverage infostealer credentials for initial access.
      evidence: Source notes infostealer correlation with ransomware attacks.
  mitigation_plan:
    - priority: short_term
      action: Review perimeter access controls and monitor network egress for unauthorized connections to onion routing infrastructure.
      owner: IT Operations
      addresses: Anubis
      evidence: Source details active leak site infrastructure.
  gaps:
    - Lack of detailed telemetry regarding the specific intrusion vector used against the victim organization.
---

## Overview

The Anubis ransomware-as-a-service group, active since December 2024, added a new manufacturing sector victim to its leak site on January 2, 2027. The target, identified as fpmht.com (FPM Heat Treating) located in the United States, suffered an alleged data breach involving 235 GB of stolen data. Anubis operates a ransomware model that includes standard encryption as well as an optional destructive wipe mode, with manufacturing ranking as one of its prominent targeted sectors.

## Impact

Anubis claimed the theft of 235 GB of data from fpmht.com, publishing the listing on its onion-based leak site.

## Recommendation

- Monitor outbound perimeter telemetry and DNS requests for traffic destined for known Anubis infrastructure IP addresses and onion leak sites.
- Block inbound connections and communication attempts associated with the infrastructure indicators provided in the threat brief at network gateways and firewalls.
- Review threat intelligence feeds and detection controls for indicators linked to Anubis affiliates, including infostealer-related credentials that frequently precede ransomware deployments.
