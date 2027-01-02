---
brief_id: brief-2027-01-02-command-and-control-curl-download-from-npm-install
event_id: brief-2027-01-02-command-and-control-curl-download-from-npm-install
revision: 1
activity_at: "2027-01-02T08:17:35Z"
title: 'Elastic Detection Rule: Curl Download Activity from npm Package Install'
slug: 2027-01-command-and-control-curl-download-from-npm-install
description: Elastic security detection rule identifying malicious npm package supply-chain compromises where install scripts use curl to download second-stage payloads over HTTP or HTTPS.
date: "2027-01-02T08:17:35Z"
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
  validation_status: Checked against Elastic detection-rules TOML source file.
tags:
  - supply-chain
  - threat-detection
  - endpoint
  - linux
  - macos
affected_os:
  - Linux
  - macOS
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1105
    technique_name: Ingress Tool Transfer
    evidence: Detects curl downloading over HTTP(S) with a short argument list, writing output to a file or launched via a shell, when the process ancestry includes a Node.js npm package execution
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.004
    subtechnique_name: Unix Shell
    evidence: Detects curl downloading over HTTP(S) with a short argument list, writing output to a file or launched via a shell, when the process ancestry includes a Node.js npm package execution
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1195
    technique_name: Supply Chain Compromise
    subtechnique_id: T1195.001
    subtechnique_name: Compromise Software Dependencies and Development Tools
    evidence: Malicious npm packages and supply-chain compromises commonly fetch a second stage from install or postinstall scripts.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/command_and_control_curl_download_from_npm_install.toml
  - https://www.elastic.co/blog/shai-hulud-worm-npm-supply-chain-compromise
rules:
  - title: Curl Download Activity from npm Package Install
    description: Detects curl downloading over HTTP(S) with an output flag or shell parent execution when spawned from a Node.js npm package execution context.
    platform: sigma
    severity: medium
    tactics:
      - command_and_control
      - execution
      - initial_access
    techniques:
      - T1059
      - T1059.004
      - T1105
      - T1195
      - T1195.001
    data_sources:
      - process_creation
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the Elastic ES|QL rule 'Curl Download Activity from npm Package Install' to monitor endpoint process execution logs.
      owner: Detection Engineering
      due: 24h
      evidence: Rule definition provided in Elastic detection-rules repository.
  hunt_leads:
    - lead: Hunt for Node.js process ancestry associated with npm or npx execution spawning curl download activity with short arguments and file output flags.
      technique_id: T1105
      data_needed:
        - Process execution logs
        - Process parent-child relationships
        - Command-line arguments
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: Detects curl downloading over HTTP(S) with a short argument list, writing output to a file or launched via a shell, when the process ancestry includes a Node.js npm package execution
  mitigation_plan:
    - priority: short_term
      action: Isolate hosts exhibiting npm package install scripts spawning curl downloads and rotate compromised user credentials or environment tokens.
      owner: SOC
      addresses: Supply-chain execution and payload download via npm lifecycle scripts
      evidence: Response and remediation section of the rule metadata.
  gaps:
    - Lack of specific file hashes or domain IOCs limits automated network perimeter blocking.
---

## Overview

Elastic has published a production detection rule designed to identify curl downloading remote HTTP or HTTPS resources with a short command line, writing output to a file or launched via a shell, within a process tree that includes Node.js executing an npm package via npx-cli.js or an npx cache path. This behavior is common in malicious npm packages and supply-chain compromises that fetch a second stage from install or postinstall scripts.

## Attack Chain

- Node.js executes an npm package via `npx-cli.js`, `npm-cli.js`, or an npx cache path during install or postinstall script execution.
- The package process ancestry spawns a shell or curl process.
- The curl utility retrieves a remote resource over HTTP or HTTPS using a short command-line argument list and writes the output via output flags or shell redirection.

## Impact

Malicious npm packages and compromised dependencies can leverage install-time script execution to download and execute second-stage payloads, leading to potential host compromise and credential theft within build environments.

## Recommendation

- Review `all_pkg_cmdline` for the `npx-cli.js` or npx-cache invocation to identify the package name, scope, and version.
- Inspect `process.command_line` for the target URL, output path, and whether the downloaded payload is piped to a shell.
- Correlate `host.id` and `user.name` to identify newly written files, outbound network connections, and additional child processes spawned from the Node.js or curl process tree.
- Isolate affected hosts, terminate the Node.js and curl process tree, and remove the malicious package and any dropped files if compromise is confirmed.
- Rotate credentials and access tokens available to the affected user or build environment, including npm tokens and cloud keys.
