---
brief_id: brief-2026-12-09-terragrunt-git-fetch-command-injection-ghsa-mgh6-c957-m897
event_id: brief-2026-12-09-terragrunt-git-fetch-command-injection-ghsa-mgh6-c957-m897
revision: 1
activity_at: "2026-12-09T13:54:44Z"
title: 'Terragrunt: Git source ref command injection (CVE-2026-104193)'
slug: 2026-12-terragrunt-git-fetch-command-injection-ghsa-mgh6-c957-m897
description: Terragrunt versions before 1.1.1 are vulnerable to command execution during Git module source download when an attacker-controlled ref value is parsed as a git option.
date: "2026-12-09T13:54:44Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:gruntwork:terragrunt:*:*:*:*:*:*:*:*
vendors:
  - gruntwork-io
products:
  - terragrunt
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: An attacker-controlled ref beginning with --upload-pack can cause Git to run a command as the Terragrunt user during download, before OpenTofu or Terraform evaluation, even if the fetch later fails.
cves:
  - id: CVE-2026-104193
    epss: 0.00706
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-mgh6-c957-m897
  - https://cveawg.mitre.org/api/cve/CVE-2026-104193
action_plan:
  hunt_leads:
    - lead: Identify child processes spawned by terragrunt where the command line arguments contain the string 'git fetch' followed by strings originating from module sources that lack an '--' separator. Specifically, look for suspicious flag injection syntax such as '--upload-pack=' within the 'ref' parameter of git commands executed by the terragrunt process.
      technique_id: T1059
      data_needed:
        - process_creation
        - process_command_line
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An attacker who controlled the ref value could make Git execute an arbitrary local command while Terragrunt was downloading the source. In affected versions, Fetch appended the repository and ref directly... Nothing separated Terragrunt's own options from the caller-influenced positional arguments.
---

## Overview
Terragrunt is a flexible orchestration tool that allows Infrastructure as Code written in OpenTofu or Terraform to scale. When Content Addressable Storage (CAS) is enabled (which is the default behavior for non-local Git sources), Terragrunt improperly constructs `git fetch` commands by failing to end option parsing before passing user-supplied `ref` values. An attacker who controls the `ref` value in a Git module source URL can provide a value beginning with `--upload-pack=<command>`, which Git interprets as an option. This results in the execution of the injected command in the security context of the user running Terragrunt during the source download phase.

## Attack Chain
- A user executes Terragrunt with a Git module source containing an attacker-controlled `ref` query parameter.
- CAS-enabled Terragrunt logic passes this `ref` through several internal Git wrappers without using an end-of-options marker (`--`).
- The underlying `git fetch` command is invoked with the malicious `ref` acting as a command-line option.
- Git executes the injected command as a transport program to communicate with the remote end, occurring before any OpenTofu or Terraform evaluation.

## Impact
Successful exploitation allows for arbitrary local command execution as the user running Terragrunt. The command executes during the download phase, regardless of whether the fetch itself eventually succeeds or fails.

## Recommendation
- Upgrade to Terragrunt version 1.1.1 or later. This release adds an end-of-options marker (`--`) to Git command invocations, preventing `ref` values from being parsed as options.
- If an upgrade is not immediately possible, disable the CAS Git path by using the `--no-cas` flag or the equivalent environment variable. 
- Treat all module source URLs and `ref` values as executable code, ensuring they are only pulled from sources that are trusted.
