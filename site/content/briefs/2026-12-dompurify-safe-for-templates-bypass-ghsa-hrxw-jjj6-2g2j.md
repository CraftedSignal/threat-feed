---
brief_id: brief-2026-12-04-dompurify-safe-for-templates-bypass-ghsa-hrxw-jjj6-2g2j
event_id: brief-2026-12-04-dompurify-safe-for-templates-bypass-ghsa-hrxw-jjj6-2g2j
revision: 1
activity_at: "2026-12-04T01:50:48Z"
title: 'DOMPurify: SAFE_FOR_TEMPLATES expression bypass (CVE-2026-144292)'
slug: 2026-12-dompurify-safe-for-templates-bypass-ghsa-hrxw-jjj6-2g2j
description: DOMPurify prior to 3.5.0 contains a vulnerability where nested form elements can be used to bypass the SAFE_FOR_TEMPLATES protection, leading to client-side template injection and XSS.
date: "2026-12-04T01:50:48Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Content verified against GHSA and vendor advisory.
cpes:
  - cpe:2.3:a:cure53:dompurify:*:*:*:*:*:*:*:*
has_poc: true
tags:
  - xss
  - template-injection
  - client-side-vulnerability
vendors:
  - cure53
products:
  - DOMPurify
product_versions:
  - product: DOMPurify
    range: < 3.5.0
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An attacker who can submit markup (a comment, a profile field, a rich-text message) gets arbitrary JavaScript execution in the page's origin for every user who views it.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059.003
    technique_name: Windows Command Shell
    evidence: A template engine that compiles the reparsed DOM can evaluate the reconstructed expression, allowing arbitrary JavaScript execution in the page origin.
cves:
  - id: CVE-2026-144292
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-hrxw-jjj6-2g2j
  - https://cveawg.mitre.org/api/cve/CVE-2026-144292
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify suspicious markup submissions in public-facing input fields containing nested <form> elements or unusual text-fragment combinations that could trigger template injection post-reparsing. Search for input strings containing patterns like '<form>.*</form>' or specific structural anomalies that bypass initial sanitizer logic while expecting secondary rendering by template engines.
      technique_id: T1190
      data_needed:
        - web_server_access_logs
        - application_input_logs
        - waf_request_logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An attacker who can submit markup (a comment, a profile field, a rich-text message) gets arbitrary JavaScript execution in the page's origin for every user who views it.
    - lead: Monitor client-side applications for anomalous JavaScript execution or unexpected template compilation errors originating from user-supplied HTML inputs. Focus on identifying instances where template engines like Vue or AngularJS compile dynamic strings into executable code, especially following DOM manipulation events that reparse sanitized content.
      technique_id: T1059.003
      data_needed:
        - browser_console_logs
        - client_side_exception_monitoring
        - content_security_policy_violation_reports
      priority: high
      confidence: medium
      disposition: convert_to_detection
      evidence: A template engine that compiles the reparsed DOM can evaluate the reconstructed expression, allowing arbitrary JavaScript execution in the page origin.
  mitigation_plan:
    - priority: immediate
      action: Upgrade DOMPurify to version 3.5.0 or later across all applications.
      evidence: This issue is fixed in version 3.5.0.
  gaps:
    - Inventory of all applications using DOMPurify with the SAFE_FOR_TEMPLATES option enabled.
---

## Overview

DOMPurify versions prior to 3.5.0 contain a security bypass vulnerability in the `SAFE_FOR_TEMPLATES` feature. An attacker can supply a specially crafted HTML string containing nested `<form>` elements that causes the library's static analysis checks to fail to identify template expression markers. This allows the serialized output to bypass sanitization. When this output is subsequently reparsed by a consumer (e.g., assigned to `innerHTML`), the browser reconstructs the template expression, enabling arbitrary JavaScript execution if a template engine compiles the resulting DOM.

## Impact

Successful exploitation results in Cross-Site Scripting (XSS). An attacker can execute arbitrary JavaScript in the context of the page origin, leading to potential session theft, unauthorized actions on behalf of the victim, and content manipulation. The exploit requires the sanitized output to be both reparsed and compiled by a template engine such as Vue or AngularJS.

## Recommendation

Upgrade DOMPurify to version 3.5.0 or later immediately. This version addresses the logic gap by ensuring that the output remains stable and safe even after a secondary re-parsing process.
