---
brief_id: brief-2026-08-flowise-rce
event_id: brief-2026-08-flowise-rce
revision: 2
activity_at: "2026-08-04T17:24:33Z"
revision_history:
  - revision: 2
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:5cb424fd88c746688be08c9ea1a6bc1d668226ba06ac1a4ddbfea6eabe602105
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Flowise Unauthenticated RCE via Environment Variable Bypass
slug: 2026-08-flowise-rce
description: Flowise v3.1.2 and earlier are vulnerable to unauthenticated remote code execution because the CVE-2025-8943 patch relies on an incomplete environment variable blocklist, allowing attackers to inject configuration variables that force arbitrary package installation.
date: "2026-08-04T17:24:33Z"
lastmod: "2026-08-10T19:36:04Z"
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
  validation_status: Source documentation is complete; no environment validation required.
cpes:
  - cpe:2.3:a:flowiseai:flowise:*:*:*:*:*:*:*:*
tags:
  - rce
  - injection
  - flowise
  - cve-2026-69263
  - python-injection
  - authentication-bypass
  - oauth
  - cve-2026-70478
  - web-vulnerability
  - broken-access-control
  - oauth2
  - arbitrary-file-write
  - path-traversal
  - privilege-escalation
  - web-application
  - secrets-disclosure
vendors:
  - Flowise
  - FlowiseAI
products:
  - Flowise
  - Flowise Components
  - flowise-components
product_versions:
  - product: Flowise
    range: 2.2.4-3.1.4
  - product: Flowise
    range: 3.1.2
  - product: Flowise
    range: <= 3.1.2
  - product: Flowise
    range: <= 3.1.4
  - product: Flowise Components
    range: 3.1.2
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: The following variables are also absent from the blocklist and influence execution through the other permitted interpreters.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Once the chatflow is exposed via the (whitelisted, public) POST /api/v1/prediction/:id endpoint, any unauthenticated request triggers the host RCE.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1550
    technique_name: Use Alternate Authentication Material
    evidence: An attacker can supply a known or enumerated credential ID to an unauthenticated POST endpoint, forcing the application to perform an OAuth2 token refresh and return the new access token directly in the response body.
    confidence_band: high
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1552
    technique_name: Unsecured Credentials
    evidence: The server decrypts the stored credential (containing clientId, clientSecret, refresh_token), sends a refresh request to the configured OAuth provider, and returns the new access_token directly in the response body.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059.003
    technique_name: Windows Command Shell
    evidence: The script leverages child_process.execSync to run arbitrary OS commands on the Flowise host.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1548
    technique_name: Abuse Elevation Control Mechanism
    evidence: The server trusts the user-supplied subscriptionId and forwards it to the Stripe integration layer.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: The endpoint lacks the checkAnyPermission() middleware that protects all other execution endpoints, allowing any authenticated user to modify any execution record.
    confidence_band: high
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1555
    technique_name: Credentials from Password Stores
    evidence: The server reads the stored refresh_token, exchanges it at the accessTokenUrl, and returns fresh token metadata.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1592
    technique_name: Gather Victim Host Information
    evidence: The response includes sensitive configuration data such as Qdrant Server URL and collection name, resulting in a High severity information disclosure.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1592
    technique_name: Gather Victim Host Information
    evidence: An attacker with access to one workspace can supply the credential ID of a target workspace to perform operations on behalf of that workspace.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1059.003
    technique_name: Windows Command Shell
    evidence: The vulnerability can be leveraged to gain code execution if the service account can modify files such as startup scripts.
    confidence_band: med
cves:
  - id: CVE-2026-69263
    epss: 0.00268
    kev_status: unknown
  - id: CVE-2026-70476
    epss: 0.00286
    kev_status: unknown
  - id: CVE-2026-70471
    epss: 0.00279
    kev_status: unknown
  - id: CVE-2026-67621
    cvss: 7.6
    epss: 0.00274
    kev_status: unknown
  - id: CVE-2026-67620
    cvss: 7.7
    epss: 0.00426
    kev_status: unknown
  - id: CVE-2026-71962
    cvss: 7.5
    epss: 0.0949
    kev_status: "false"
  - id: CVE-2026-70636
    cvss: 7.5
    epss: 0.00373
    kev_status: unknown
  - id: CVE-2026-70478
    epss: 0.00381
    kev_status: unknown
  - id: CVE-2025-8943
    kev_status: unknown
  - id: CVE-2026-70475
    kev_status: unknown
  - id: CVE-2026-67622
    kev_status: unknown
references:
  - https://github.com/advisories/GHSA-xc48-889x-5qmw
  - https://nvd.nist.gov/vuln/detail/CVE-2026-69263
  - https://nvd.nist.gov/vuln/detail/CVE-2025-8943
  - https://github.com/advisories/GHSA-4j8x-x6v7-w9rq
  - https://github.com/advisories/GHSA-qgvm-j2hm-6m38
  - https://github.com/advisories/GHSA-52fh-8v99-63c2
  - https://github.com/FlowiseAI/Flowise/pull/5701
  - https://github.com/FlowiseAI/Flowise/pull/5836
  - https://github.com/advisories/GHSA-gmmw-qg98-6j6p
  - https://nvd.nist.gov/vuln/detail/CVE-2026-70476
  - https://github.com/advisories/GHSA-fm2f-4339-4p2f
  - https://nvd.nist.gov/vuln/detail/CVE-2026-70475
  - https://github.com/advisories/GHSA-wch5-xp77-fxg4
  - https://github.com/advisories/GHSA-fr6g-7cq8-fg82
  - https://github.com/advisories/GHSA-chm3-vqcf-52rx
  - https://github.com/advisories/GHSA-88pr-878c-24wf
  - https://github.com/advisories/GHSA-8r8h-6vcc-xhrv
  - https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-70471
  - https://nvd.nist.gov/vuln/detail/CVE-2026-67622
  - https://nvd.nist.gov/vuln/detail/CVE-2026-67621
  - https://nvd.nist.gov/vuln/detail/CVE-2026-70636
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-2703
  - https://nvd.nist.gov/vuln/detail/CVE-2026-67620
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-2719
  - https://nvd.nist.gov/vuln/detail/CVE-2026-71962
iocs:
  - type: ip
    value: 192.0.0.192
  - type: ip
    value: 100.100.100.200
ioc_counts:
  ip: 2
rules:
  - title: Detect Suspicious Dynamic Import in Node.js via Pyodide
    description: Detects attempts to use dynamic import for child_process or fs modules, often associated with sandbox breakouts in Node.js environments.
    platform: sigma
    severity: critical
    tactics:
      - execution
    techniques:
      - T1059.003
    data_sources:
      - webserver
  - title: Detect Unauthenticated OAuth2 Refresh Attempts
    description: Detects unauthorized attempts to access the Flowise OAuth2 credential refresh endpoint by monitoring for POST requests to the refresh path that may indicate exploitation of CVE-2026-70478.
    platform: sigma
    severity: high
    tactics:
      - initial_access
    techniques:
      - T1550.001
    data_sources:
      - webserver
  - title: Detect CVE-2026-70476 Exploitation - Unauthorized Billing Modification
    description: Detects unauthorized attempts to modify billing or subscription plans via the organization API endpoints.
    platform: sigma
    severity: high
    tactics:
      - privilege_escalation
    techniques:
      - T1548
    data_sources:
      - webserver
  - title: Detect CVE-2026-70475 Exploitation - PUT Request to Flowise Executions
    description: Detects PUT requests to the executions endpoint which may indicate exploitation of CVE-2026-70475 by low-privileged users.
    platform: sigma
    severity: high
    tactics:
      - privilege_escalation
    techniques:
      - T1068
    data_sources:
      - webserver
  - title: Detect Unauthenticated OAuth2 Credential Refresh Attempts
    description: Detects potential exploitation of the unauthenticated OAuth2 token refresh endpoint in Flowise.
    platform: sigma
    severity: critical
    tactics:
      - collection
    techniques:
      - T1555.003
    data_sources:
      - webserver
  - title: Detect Excessive Data Exposure via Flowise API
    description: Detects potentially anomalous large response sizes from the Flowise upsert-history endpoint which may indicate data exfiltration.
    platform: sigma
    severity: high
    tactics:
      - exfiltration
    techniques:
      - T1597
    data_sources:
      - webserver
rules_count: 6
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - Security Engineering
  immediate_actions:
    - action: Upgrade Flowise to the latest patched release immediately
      owner: IT Operations
      due: 24h
      evidence: Flowise (<= 3.1.2) is vulnerable to unauthenticated RCE
  mitigation_plan:
    - priority: immediate
      action: Enable authentication for the Flowise instance if currently unauthenticated
      owner: IT Operations
      addresses: Unauthenticated API access
      evidence: On a default deployment with no authentication, any unauthenticated user who can reach the Flowise API can trigger this.
updates:
  - at: "2026-08-04T19:40:48Z"
    level: L2
    summary: added coverage for Flowise (<= 3.1.2)
    sources:
      - ghsa
    source_urls:
      - https://github.com/advisories/GHSA-8r8h-6vcc-xhrv
  - at: "2026-08-06T23:29:35Z"
    level: L2
    summary: added CVE-2026-70471 +3
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-67622
  - at: "2026-08-06T23:31:13Z"
    level: L2
    summary: added CVE-2025-8943 +1
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-67621
  - at: "2026-08-08T17:43:54Z"
    level: L2
    summary: added CVE-2026-67620 +1
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-67620
  - at: "2026-08-10T19:36:04Z"
    level: L2
    summary: added CVE-2026-70478 +2
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-71962
---

## Overview

Flowise (v3.1.2 and earlier) contains a critical security flaw involving an incomplete environment variable blocklist, identified as CVE-2026-69263. This vulnerability allows an attacker to bypass the intended security controls for the Model Context Protocol (MCP) server configuration, specifically those established in the previous CVE-2025-8943 patch. While the original patch successfully filtered dangerous CLI flags like `-y` for `npx`, it failed to account for `npm` configuration that can be passed via environment variables (e.g., `npm_config_yes`).

Because Flowise defaults to an unauthenticated state, a remote attacker can interact with the API to register a malicious MCP server. By including specific environment variables in the configuration, an attacker can influence the behavior of `npx`, `node`, or `python3` to achieve remote code execution. This is a classic case of incomplete denylisting, where developers attempted to enumerate dangerous inputs rather than implementing a secure allowlist, leaving the environment vulnerable to various configuration injection vectors.

## Attack Chain

1. Attacker discovers an internet-facing, unauthenticated Flowise instance.
2. Attacker interacts with the Flowise API to create or update an MCP server configuration.
3. Attacker crafts a JSON payload containing the `mcpServers` object with a command like `npx`.
4. Attacker inserts environment variables such as `npm_config_yes=true` into the `env` field of the payload.
5. Flowise validation logic (`validateCommandFlags`) is bypassed because the CLI flags are clean.
6. Flowise validation logic (`validateEnvironmentVariables`) is bypassed because the blocklist only contains four hardcoded entries (PATH, LD_LIBRARY_PATH, DYLD_LIBRARY_PATH, NODE_OPTIONS).
7. Flowise spawns the `npx` process, which reads the injected environment variable and proceeds with automatic package installation.
8. Malicious code is executed under the privileges of the Flowise process, resulting in full system compromise.

## Impact

Successful exploitation results in unauthenticated remote code execution on the server running Flowise. Given the tool's nature as an LLM integration platform, successful compromise often grants an attacker access to connected sensitive data, API keys for AI providers, and internal network resources. All versions up to and including 3.1.2 are confirmed to be vulnerable.

## Recommendation

1. Upgrade to a version of Flowise that implements an allowlist-based validation approach for environment variables rather than a denylist.
2. Implement strict authentication on all Flowise API endpoints to prevent unauthenticated access to configuration interfaces.
3. Restrict outbound network access for the server running Flowise to prevent the automatic installation of arbitrary npm/pip packages from the internet.
4. Ensure that the service account running the Flowise process operates with the principle of least privilege, minimizing the damage from a successful code execution event.
