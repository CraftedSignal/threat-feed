---
brief_id: brief-2026-06-orkes-conductor-rce
event_id: brief-2026-06-orkes-conductor-rce
revision: 2
activity_at: "2026-12-07T19:34:42Z"
revision_history:
  - revision: 2
    at: "2026-12-07T19:34:42Z"
    checksum: sha256:d327be98cf425d97238282d61fd21632afee4b645cf7aeea655b7372ea4cd6e4
    summary: added coverage for Conductor (< 3.30.2)
    changed_fields:
      - action_plan
      - content
      - cpes
      - cves
      - exploitation_evidence
      - has_poc
      - lastmod
      - poc_references
      - priority
      - priority_score
      - priority_signals
      - qa_status
      - references
      - rules
      - source_assessment
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=4241813A-E97F-534E-AB03-5686DA49AD86&utm_source=rss&utm_medium=rss
title: 'Orkes Conductor: Unauthenticated remote code execution (CVE-2026-58138)'
slug: 2026-06-orkes-conductor-rce
description: Orkes Conductor versions prior to 3.30.2 contain a critical vulnerability allowing unauthenticated remote code execution via malicious expressions in INLINE workflow tasks.
date: "2026-06-30T19:20:22Z"
lastmod: "2026-12-07T19:33:44Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Content verified against primary CVE and public exploit reporting.
cpes:
  - cpe:2.3:a:orkes:conductor:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=4241813A-E97F-534E-AB03-5686DA49AD86&utm_source=rss&utm_medium=rss
tags:
  - RCE
  - vulnerability
  - Java
  - Conductor
  - web-application
  - cve-2026-58138
  - orkes-conductor
vendors:
  - Orkes
products:
  - Conductor
  - Conductor 3.21.21
  - Conductor 3.30.1
product_versions:
  - product: Conductor
    range: < 3.30.2
  - product: Conductor 3.21.21
    range: < 3.30.2
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Orkes Conductor 3.21.21 before 3.30.2 contains an unauthenticated remote code execution vulnerability that allows remote attackers to execute arbitrary OS commands by submitting inline workflow definitions containing malicious JavaScript or Python expressions to the workflow API endpoint prior to authentication.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.007
    subtechnique_name: JavaScript
    evidence: malicious JavaScript or Python expressions to the workflow API endpoint prior to authentication.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.006
    subtechnique_name: Python
    evidence: malicious JavaScript or Python expressions to the workflow API endpoint prior to authentication.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Attackers can exploit unsandboxed GraalVM evaluators... to invoke arbitrary system commands via Java reflection or direct subprocess calls.
    confidence_band: high
cves:
  - id: CVE-2026-58138
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-58138
  - https://sploitus.com/exploit?id=21D020CF-21B0-55A8-BA7E-316F76903171&utm_source=rss&utm_medium=rss
  - https://www.securityweek.com/critical-orkes-conductor-vulnerability-exploited-in-attacks/
  - https://cveawg.mitre.org/api/cve/CVE-2026-58138
  - https://sploitus.com/exploit?id=4241813A-E97F-534E-AB03-5686DA49AD86
  - https://sploitus.com/exploit?id=4241813A-E97F-534E-AB03-5686DA49AD86&utm_source=rss&utm_medium=rss
iocs:
  - type: url
    value: https://sploitus.com/exploit?id=21D020CF-21B0-55A8-BA7E-316F76903171
  - type: url
    value: https://www.vulncheck.com/advisories/orkes-conductor-unauthenticated-rce-via-graalvm-script-evaluators
ioc_counts:
  url: 2
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Upgrade all Conductor instances to version 3.30.2 or later.
      owner: IT Operations
      due: 24h
      evidence: 'Remediation per the template: upgrade to Orkes Conductor 3.30.2 or later.'
    - action: Audit access logs for requests to /api/metadata/workflow and /api/workflow/ endpoints from unauthorized sources.
      owner: SOC
      due: 24h
      evidence: The community REST API carries no authentication by default... register a workflow with such a task and starting it is unauthenticated RCE.
  hunt_leads:
    - lead: Investigate REST API logs for anomalous workflow registrations containing JavaScript or Python evaluators.
      technique_id: T1190
      data_needed:
        - HTTP API access logs
        - Workflow registration payloads
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: POST /api/metadata/workflow registers a workflow definition whose single INLINE task carries the malicious expression.
  mitigation_plan:
    - priority: immediate
      action: Upgrade Orkes Conductor to 3.30.2 or later.
      owner: IT Operations
      addresses: CVE-2026-58138
      evidence: 'Remediation per the template: upgrade to Orkes Conductor 3.30.2 or later.'
updates:
  - at: "2026-06-30T20:04:15Z"
    level: L2
    summary: poc_available; OS linux
    sources:
      - sploitus
  - at: "2026-09-18T09:27:05Z"
    level: L2
    summary: conductor 3.21.21 version < 3.30.2
    sources:
      - securityweek
    source_urls:
      - https://www.securityweek.com/critical-orkes-conductor-vulnerability-exploited-in-attacks/
  - at: "2026-12-07T19:33:44Z"
    level: L2
    summary: added coverage for Conductor (< 3.30.2)
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=4241813A-E97F-534E-AB03-5686DA49AD86&utm_source=rss&utm_medium=rss
---

## Overview
Orkes Conductor versions 3.21.21 through 3.30.1 are vulnerable to an unauthenticated remote code execution (RCE) vulnerability (CVE-2026-58138). The vulnerability resides in the INLINE workflow task, which processes user-provided JavaScript or Python expressions using an unsandboxed GraalVM evaluator. When configured with allowHostAccess(HostAccess.ALL) or allowAllAccess(true), the evaluator allows workflows to reflectively access Java system classes, enabling attackers to execute arbitrary OS commands via java.lang.Runtime or ProcessBuilder. Publicly available exploit code demonstrates that an unauthenticated attacker can register and trigger malicious workflows via the Conductor REST API.

## Attack Chain
1. Attacker performs an unauthenticated POST request to /api/metadata/workflow to register a workflow definition containing a malicious INLINE task.
2. The INLINE task inputParameters specify an evaluatorType of "javascript" or "python" and an expression designed to reflectively access Java system objects.
3. Attacker triggers the workflow via an unauthenticated POST request to /api/workflow/{name}.
4. The Orkes Conductor orchestrator evaluates the input expression within a GraalVM context configured with host access enabled.
5. The script uses Java reflection (e.g., $.getClass().getClass()) to load java.lang.Runtime and invoke .exec(), executing arbitrary OS commands on the underlying host.
6. The command output is captured and returned within the workflow task result, which the attacker retrieves via a GET request to /api/workflow/{wfid}?includeTasks=true.

## Impact
Successful exploitation allows unauthenticated attackers to execute arbitrary system commands with the privileges of the Conductor service. By default, this results in code execution as the user running the orchestrator process, which is often root in default Docker container deployments.

## Recommendation
- Upgrade Orkes Conductor to version 3.30.2 or later immediately to apply necessary access restrictions to the GraalVM evaluators.
- Implement authentication for all Conductor REST API endpoints to prevent unauthenticated access.
- Ensure the Conductor service runs with least-privilege permissions, avoiding root access in container environments.
- Restrict permissions for workflow registration and execution to trusted users.
