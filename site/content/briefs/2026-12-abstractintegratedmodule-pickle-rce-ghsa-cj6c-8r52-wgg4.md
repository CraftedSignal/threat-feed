---
brief_id: brief-2026-12-23-abstractintegratedmodule-pickle-rce-ghsa-cj6c-8r52-wgg4
event_id: brief-2026-12-23-abstractintegratedmodule-pickle-rce-ghsa-cj6c-8r52-wgg4
revision: 1
activity_at: "2026-12-23T00:17:49Z"
title: Micro-Novelty AbstractIntegratedModule P2P Deserialization Vulnerability (CVE-2026-97386)
slug: 2026-12-abstractintegratedmodule-pickle-rce-ghsa-cj6c-8r52-wgg4
description: Micro-Novelty AbstractIntegratedModule contains a critical remote code execution vulnerability in its P2P layer due to the use of pickle.loads on untrusted data prior to signature verification.
date: "2026-12-23T00:17:49Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:micro-novelty:integratedpipeline-framework-for-continual-learning-machine-learning-models:*:*:*:*:*:*:*:*
vendors:
  - Micro-Novelty
products:
  - IntegratedPipeline-Framework-for-Continual-learning-Machine-Learning-Models
cves:
  - id: CVE-2026-97386
    epss: 0.00989
    kev_status: "false"
references:
  - https://cveawg.mitre.org/api/cve/CVE-2026-97386
  - https://github.com/advisories/GHSA-cj6c-8r52-wgg4
---

## Overview
AbstractIntegratedModule is a framework for building stateful continual-learning machine learning models optimized for edge devices. A vulnerability exists in the P2P socket receive path where the application calls `pickle.loads` on untrusted peer data before verifying the message signature. This flaw allows an attacker with network reachability to the P2P socket to execute arbitrary code before signature authentication occurs.

## Impact
Successful exploitation allows unauthenticated remote code execution. Because deserialization occurs prior to signature verification, existing authentication checks cannot prevent the execution of malicious payloads.

## Recommendation
Upgrade to AbstractIntegratedModule version 0.8.2 or later. All users utilizing P2P for deployment must use version 0.8.2 or later to address the vulnerability. While existing SSL-based authentication and rate-limiting features are present in older versions, they do not remediate the insecure deserialization ordering.
