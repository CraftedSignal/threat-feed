---
brief_id: brief-2026-12-24-rsyslog-tls-wildcard
event_id: brief-2026-12-24-rsyslog-tls-wildcard
revision: 1
activity_at: "2026-12-24T00:56:48Z"
title: 'rsyslog: TLS OpenSSL driver wildcard peer validation vulnerability'
slug: 2026-12-rsyslog-tls-wildcard
description: The rsyslog OpenSSL network stream driver incorrectly validates wildcard permitted peers against certificate subject fields, potentially allowing unauthorized peers to establish connections.
date: "2026-12-24T00:56:48Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Source provides commit-level fix; environmental validation of package versions is required.
tags:
  - vulnerability
  - network-security
vendors:
  - rsyslog
products:
  - rsyslog
references:
  - https://seclists.org/oss-sec/2026/q4/1301
  - https://github.com/rsyslog/rsyslog/security/advisories/GHSA-cgw2-vc9c-p4g9
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all rsyslog deployments using the OpenSSL driver.
      owner: IT Operations
      due: 48h
      evidence: Advisory GHSA-cgw2-vc9c-p4g9 affects the OpenSSL network stream driver.
  mitigation_plan:
    - priority: medium_term
      action: Apply patch from commit 90227d14985a6c1f7a6ae4a3e0e834b7aa2911e9.
      owner: IT Operations
      addresses: GHSA-cgw2-vc9c-p4g9
      evidence: https://github.com/rsyslog/rsyslog/commit/90227d14985a6c1f7a6ae4a3e0e834b7aa2911e9
---

## Overview

A vulnerability (GHSA-cgw2-vc9c-p4g9) exists in the rsyslog OpenSSL network stream driver where wildcard permitted peers match other certificate subject fields. This flaw allows non-permitted peers to connect to an rsyslog instance if they present a certificate containing a subject field that satisfies the overly permissive matching logic.

## Recommendation

* Inventory all systems utilizing rsyslog with the OpenSSL network stream driver enabled.
* Apply the patch provided in the official rsyslog repository: https://github.com/rsyslog/rsyslog/commit/90227d14985a6c1f7a6ae4a3e0e834b7aa2911e9.
