---
brief_id: brief-2026-11-26-argonhunt
event_id: brief-2026-11-26-argonhunt
revision: 1
activity_at: "2026-11-26T21:17:38Z"
title: 'Operation ArgonHunt: Staging Server Exposes Crypto Exchange Breach and Stolen AI API Keys'
slug: 2026-11-argonhunt
description: A misconfigured staging server exposed the toolkit and stolen data of an operator who successfully compromised a cryptocurrency exchange and stockpiled thousands of harvested AI API keys.
date: "2026-11-26T21:17:38Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://socradar.io/blog/argonhunt-crypto-breach-stolen-ai-api-keys/
  observed_at: "2026-11-26T21:17:38Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
vendors:
  - Anthropic
  - Google
  - OpenAI
  - OpenRouter
  - xAI
products:
  - Anthropic API
  - Gemini
  - OpenAI API
  - OpenRouter
  - xAI API
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1110
    technique_name: Brute Force
    evidence: One script cycles through all 10,000 four-digit SMS codes on 12 parallel threads, and a variant targets the six-digit code in the password reset flow.
references:
  - https://socradar.io/blog/argonhunt-crypto-breach-stolen-ai-api-keys/
iocs:
  - type: ip
    value: 176.65.148.2
ioc_counts:
  ip: 1
action_plan:
  hunt_leads:
    - lead: Identify authentication service logs (e.g., SMS provider or MFA gateway logs) or web server authentication endpoint logs showing high-frequency, sequential, or patterned bursts of unique four- or six-digit code submissions originating from a single source IP address, specifically targeting password reset flows or login verification pages.
      technique_id: T1110
      data_needed:
        - Web application access logs
        - Authentication service logs
        - MFA provider logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: One script cycles through all 10,000 four-digit SMS codes on 12 parallel threads, and a variant targets the six-digit code in the password reset flow.
---

## Overview
Researchers at SOCRadar discovered a staging server (176.65.148[.]2) that exposed its entire /tmp directory via an open HTTP file listing on port 8099. The directory contained over 1,600 files, totaling 700 MB of attack scripts, logs, and stolen data documenting an operation tracked as Operation ArgonHunt.

## Attack Chain
The operator targets cryptocurrency exchanges by exploiting weak administrative credentials, including unsalted MD5 hashes and SMS OTP codes. The operator utilizes MySQL general log manipulation to achieve code execution and InfluxDB subscription mechanisms to perform Server-Side Request Forgery (SSRF) against internal administrative panels. Scripts identified in the directory interact directly with production databases to forge withdrawal records for BTC, ETH, and USDT.

## Impact
- Cryptocurrency Exchange: Unauthorized modification of production databases to forge withdrawal requests. Logs record over 200 forged entries across BTC, ETH, and USDT.
- AI API Keys: The operator stockpiled 44,096 unique AI API keys, including 26,633 for Gemini and 14,504 for OpenAI. Of the total keys, 2,686 were confirmed as working by the operator.

## Recommendation
No specific vendor remediation is provided for this unauthorized access incident; secure systems against the techniques described by implementing robust authentication and restricting database access.
