---
brief_id: brief-2026-12-31-android-post-quantum-tls
event_id: brief-2026-12-31-android-post-quantum-tls
revision: 1
activity_at: "2026-12-31T23:12:59Z"
title: Google updates Android network stack for quantum-resistant TLS 1.3
slug: 2026-12-android-post-quantum-tls
description: Google is transitioning Android 12 and newer devices to the hybrid post-quantum key exchange mechanism X25519MLKEM768 to mitigate future quantum-enabled 'harvest-now, decrypt-later' risks.
date: "2026-12-31T23:12:59Z"
type: advisory
types:
  - advisory
severities:
  - informational
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: unlikely
tags:
  - cryptography
  - mobile
  - network-security
vendors:
  - Google
products:
  - Android
affected_os:
  - Android 12 and higher
references:
  - https://thehackernews.com/2026/12/google-rolls-out-post-quantum-tls.html
action_plan:
  priority: monitor_or_close
  mitigation_plan:
    - priority: short_term
      action: Migrate server certificate chains to P-384 ECDSA or RSA, ensuring no reliance on ECDSA P-256 public CA certificates.
      evidence: Google is phasing out trust in public P-256 Certificate Authority (CA) root and intermediate certificates.
    - priority: medium_term
      action: Update OkHttp, Cronet, and Conscrypt libraries to ensure compatibility with TLS 1.3 and quantum-resistant requirements.
      evidence: Updating the embedded OkHttp, Cronet, and Conscrypt libraries or migrating them to platform-managed alternatives.
---

## Overview
Google has announced an upgrade to the Android network stack to improve resistance against future quantum computing threats. Starting in January 2027, Android 12 and newer devices will prioritize the hybrid post-quantum key exchange mechanism X25519MLKEM768, which combines classical X25519 with NIST's ML-KEM-768, for TLS 1.3 connections.

## Impact
Google intends to phase out trust in public P-256 Certificate Authority (CA) root and intermediate certificates. This change is expected to occur shortly after Chrome's planned transition on March 15, 2027. Servers that do not support post-quantum cryptography will rely on fallback algorithms, prioritizing P-384, followed by X25519, and finally P-256.

## Recommendation
To prepare for this transition, Google advises app developers to:
* Ensure servers, CDNs, load balancers, and TLS-terminating endpoints are RFC 9846 (TLS 1.3) compliant and handle multi-packet TLS ClientHello messages.
* Migrate server certificate chains away from relying on ECDSA P-256 public CA certificates (root or intermediate) to P-384 ECDSA or RSA chains.
* Avoid static certificate or root pinning.
* Update dependencies including Conscrypt, Cronet, and OkHttp; specifically removing transitive OkHttp dependencies older than 3.12.
* Test TLS changes by enrolling devices in the Google system services public beta in January 2027.
