---
brief_id: brief-2026-12-03-credsweeper-injection-ghsa-q5pw-pp6j-mvfc
event_id: brief-2026-12-03-credsweeper-injection-ghsa-q5pw-pp6j-mvfc
revision: 1
activity_at: "2026-12-03T05:17:45Z"
title: CredSweeper GitHub Action argument injection and remote code execution
slug: 2026-12-credsweeper-injection-ghsa-q5pw-pp6j-mvfc
description: The CredSweeper GitHub Action contains an argument injection vulnerability that allows attackers to execute arbitrary commands by injecting the --log_config argument.
date: "2026-12-03T05:17:45Z"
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
vendors:
  - Samsung
products:
  - CredSweeper
product_versions:
  - product: CredSweeper
    range: '>= 1.11.6, < 1.17.0'
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: An attacker who can influence those action inputs can inject --log_config <malicious.yml>, which makes CredSweeper load attacker-chosen logging configuration... leading to arbitrary command execution on the GitHub Actions runner.
    confidence_band: high
references:
  - https://github.com/advisories/GHSA-q5pw-pp6j-mvfc
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify GitHub Action workflow executions where the CredSweeper action receives unexpected string values in the 'error' or 'hashed' inputs, specifically looking for values containing '--log_config' or unexpected file paths in the 'hashed' input field.
      technique_id: T1059
      data_needed:
        - GitHub Actions workflow run logs
        - Workflow input parameter telemetry
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An attacker who can influence those action inputs can inject --log_config <malicious.yml>, which makes CredSweeper load attacker-chosen logging configuration and pass it into Python's logging.config.dictConfig(...). Because logging configuration supports callable factories through the () key, this leads to arbitrary command execution on the GitHub Actions runner.
  mitigation_plan:
    - priority: immediate
      action: Update CredSweeper GitHub Action to version 1.17.0 or later.
      evidence: Fixed versions established by the GHSA advisory.
  gaps:
    - Lack of centralized logging for GitHub Action input parameter values.
---

## Overview

The CredSweeper GitHub Action (v1.11.6 through v1.16.0) is vulnerable to argument injection, which leads to arbitrary command execution on GitHub Actions runners. The action improperly passes user-provided input fields as raw CLI tokens to the underlying CredSweeper Python tool. By manipulating these inputs, an attacker can inject the --log_config argument to point to a malicious YAML configuration file. Because the application processes this file using logging.config.dictConfig, it triggers the instantiation of arbitrary callables specified in the configuration, such as subprocess.Popen.

## Attack Chain

1. Attacker identifies a CI/CD pipeline using the vulnerable CredSweeper GitHub Action.
2. Attacker gains influence over the action inputs, typically by submitting a pull request that triggers the workflow.
3. Attacker crafts a malicious logging configuration file and ensures it is present on the runner (e.g., as part of the repository).
4. Attacker injects `--log_config` and the path to the malicious configuration file into the action's `error` or `hashed` input parameters.
5. The GitHub Action runner executes the CredSweeper CLI with the injected command-line arguments.
6. The CredSweeper tool initializes its logger using the attacker-supplied YAML configuration.
7. The `dictConfig` function parses the configuration and invokes the malicious callable (e.g., `subprocess.Popen`), executing the attacker's command.

## Impact

Successful exploitation results in arbitrary command execution on the CI/CD runner. Attackers can leverage this to steal repository secrets, exfiltrate CI environment tokens, modify build artifacts, or conduct lateral movement from the runner.

## Recommendation

1. Update to CredSweeper GitHub Action version 1.17.0 or later immediately.
2. In GitHub Action wrappers, replace generic raw argument passthrough inputs with strict boolean or allowlisted flags.
3. Ensure that sensitive configuration-loading functionality, such as `--log_config`, is not accessible via user-controlled action inputs.
