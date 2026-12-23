---
brief_id: brief-2026-12-22-ivanti-itsm-breach
event_id: brief-2026-12-22-ivanti-itsm-breach
revision: 2
activity_at: "2026-12-23T13:23:02Z"
revision_history:
  - revision: 2
    at: "2026-12-23T13:23:02Z"
    checksum: sha256:680a519afdb9f93289faf863a60dad677c7e2de90550104b7c37d4366c5579fe
    summary: added coverage for Ivanti ITSM
    changed_fields:
      - lastmod
      - references
      - tags
      - updates
    source_urls:
      - https://www.securityweek.com/ivanti-halts-itsm-cloud-in-response-to-ai-assisted-cyberattack/
title: Ivanti ITSM Cloud Breach and Storm-3429 Activity
slug: 2026-12-ivanti-itsm-breach
description: Storm-3429 accessed Ivanti's cloud-hosted ITSM platform to obtain customer integration secrets and authenticate to Microsoft 365 tenants.
date: "2026-12-22T16:23:17Z"
lastmod: "2026-12-23T13:18:28Z"
type: threat
types:
  - threat
severities:
  - high
actors:
  - Storm-3429
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://socradar.io/blog/ivanti-itsm-breach-storm-3429-microsoft-365/
  observed_at: "2026-12-22T16:23:17Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
tags:
  - cloud
  - saas
  - credential-theft
  - supply-chain
  - cloud-security
  - ai-assisted
vendors:
  - Ivanti
  - Microsoft
products:
  - Ivanti ITSM
  - Microsoft 365
references:
  - https://socradar.io/blog/ivanti-itsm-breach-storm-3429-microsoft-365/
  - https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US
  - https://x.com/MsftSecIntel/status/2135135786915807389
  - https://thehackernews.com/2026/12/microsoft-links-ivanti-credential-abuse.html
  - https://www.securityweek.com/ivanti-halts-itsm-cloud-in-response-to-ai-assisted-cyberattack/
updates:
  - at: "2026-12-23T13:18:28Z"
    level: L1
    summary: added coverage for Ivanti ITSM
    sources:
      - securityweek
    source_urls:
      - https://www.securityweek.com/ivanti-halts-itsm-cloud-in-response-to-ai-assisted-cyberattack/
---

## Overview
Ivanti experienced a security incident in its cloud-hosted IT Service Management (ITSM) service where unauthorized actors accessed a database containing customer integration credentials. Microsoft tracks the activity as Storm-3429. Harvested credentials include Exchange OAuth secrets, Microsoft Entra ID client secrets, SAML and ADFS certificates, LDAP bind passwords, and various API keys and integration tokens.

## Attack Chain
Beginning December 17, 2026, Storm-3429 used stolen secrets to sign in to customer Microsoft 365 tenants as Ivanti-linked Entra applications. This method bypasses password and MFA challenges. The actor conducted reconnaissance, performed mailbox searches, and established persistent access. Microsoft reports the actor used an agentic offensive framework, with Ivanti identifying the use of automated, AI-driven tooling including ARTEX.

## Impact
Impact is constrained by the existing permissions of the compromised integrations. Integrations with high-privilege permissions, such as Mail.ReadWrite or Directory.Read.All, present the highest risk for data access and unauthorized configuration changes. Microsoft has not disclosed the volume of searched mailboxes or whether messages were exfiltrated.

## Recommendation
Ivanti advises customers to treat all credentials shared with the hosted ITSM service as exposed, rotate them, and update the service once it resumes. Prioritize rotation for email, collaboration, and identity management credentials. Defenders should review Entra ID logs for anomalous sign-ins, unauthorized application changes, or Graph activity originating from Ivanti-linked applications. On-premises customers should ensure November 2026 security patches are installed and consider suspending Anonymous User functionality.
