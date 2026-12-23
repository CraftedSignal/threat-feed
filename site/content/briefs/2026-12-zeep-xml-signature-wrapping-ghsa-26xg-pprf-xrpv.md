---
brief_id: brief-2026-12-23-zeep-xml-signature-wrapping-ghsa-26xg-pprf-xrpv
event_id: brief-2026-12-23-zeep-xml-signature-wrapping-ghsa-26xg-pprf-xrpv
revision: 1
activity_at: "2026-12-23T00:18:15Z"
title: 'zeep: XML signature wrapping in WS-Security signature verification (CVE-2026-150361)'
slug: 2026-12-zeep-xml-signature-wrapping-ghsa-26xg-pprf-xrpv
description: The zeep library's WS-Security implementation is vulnerable to XML Signature Wrapping (XSW), allowing attackers to bypass authentication and force applications to process forged, unsigned SOAP bodies.
date: "2026-12-23T00:18:15Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:mvantellingen:zeep:*:*:*:*:*:*:*:*
has_poc: true
vendors:
  - mvantellingen
products:
  - zeep
product_versions:
  - product: zeep
    range: '>= 0.26.0, < 5.0.0'
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: This is exploitable by anyone who can obtain a single message signed by the trusted party (for example another recipient of messages from the same signer) and can deliver a message to the application, or intercept its traffic.
cves:
  - id: CVE-2026-150361
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-26xg-pprf-xrpv
  - https://cveawg.mitre.org/api/cve/CVE-2026-150361
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify anomalous SOAP requests containing both a 'soap:Header' element with 'ds:Signature' and a 'soap:Body' where the 'wsu:Id' attribute reference in the signature does not correspond to the direct child 'soap:Body' element of the 'soap:Envelope'. Monitor for nested 'wsu:Id' attributes within non-standard header structures that match the digest referenced in the 'ds:Signature'.
      technique_id: T1190
      data_needed:
        - WAF_Logs
        - Application_Payload_Inspection
        - Network_Traffic_Payload
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An attacker can move the original, signed Body into another part of the envelope (e.g. a bogus header element) and insert their own Body. Verification checked that the signature was cryptographically valid for the elements it referenced, but not that those elements were the ones the application processes.
  mitigation_plan:
    - priority: immediate
      action: Upgrade zeep to 5.0.0 or later.
      evidence: 'CVE-2026-150361 / zeep: fixed release 5.0.0 (affected >= 0.26.0, < 5.0.0)'
  gaps:
    - No specific Sigma rule possible due to lack of standard logging for SOAP-layer message contents in common SIEM/EDR.
---

## Overview
zeep versions from 0.26.0 prior to 5.0.0 contain an XML Signature Wrapping (XSW) vulnerability in the WS-Security signature verification process. The library fails to enforce the uniqueness of wsu:Id values and does not verify that the SOAP body processed by the application is the specific element signed by the trusted party. An attacker with access to a message signed by a trusted party can move the legitimate, signed body to a different part of the envelope and inject a forged, unsigned SOAP body, which the application will process as authentic.

## Attack Chain
1. The attacker obtains a legitimate SOAP envelope previously signed by a trusted party.
2. The attacker moves the signed Body element to a different location within the SOAP Header (e.g., a bogus element).
3. The attacker inserts a new, forged and unsigned Body element as a direct child of the Envelope.
4. The attacker delivers this crafted message to an application using a vulnerable version of zeep.
5. The zeep library executes verify_envelope(), which verifies the signature against the moved, original body element.
6. The application processes the forged, unsigned body while incorrectly assuming the entire message is authentic.

## Impact
Applications relying on zeep to verify incoming SOAP messages can be manipulated into accepting forged message content as authentic. This vulnerability is exploitable by anyone capable of intercepting traffic or delivering messages to an application that utilizes zeep's signature verification.

## Recommendation
Upgrade the zeep package to version 5.0.0 or later immediately. Users who do not utilize signature verification are not affected by this vulnerability.
