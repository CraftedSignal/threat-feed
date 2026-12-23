---
brief_id: brief-2026-12-23-openclaw-sdk-code-exec-ghsa-5mrc-77hj-xjxv
event_id: brief-2026-12-23-openclaw-sdk-code-exec-ghsa-5mrc-77hj-xjxv
revision: 1
activity_at: "2026-12-23T00:27:14Z"
title: 'OpenClaw: Workspace Cloud SDK arguments could execute code during Gmail setup'
slug: 2026-12-openclaw-sdk-code-exec-ghsa-5mrc-77hj-xjxv
description: OpenClaw versions before 2026.8.1 are vulnerable to arbitrary code execution when an untrusted workspace .env file sets the CLOUDSDK_PYTHON_ARGS environment variable during the Gmail setup flow.
date: "2026-12-23T00:27:14Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:openclaw:openclaw:*:*:*:*:*:npm:*:*
vendors:
  - OpenClaw
products:
  - OpenClaw
product_versions:
  - product: OpenClaw
    range: '>= 2026.3.28, < 2026.8.1'
cves:
  - id: CVE-2026-100570
    cvss: 7.8
    epss: 0.00134
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-5mrc-77hj-xjxv
  - https://cveawg.mitre.org/api/cve/CVE-2026-100570
---

## Overview
OpenClaw (npm package 'openclaw') versions 2026.3.28 through 2026.8.0 allow an untrusted workspace .env file to set the CLOUDSDK_PYTHON_ARGS environment variable. When an operator starts OpenClaw in attacker-controlled workspace content and subsequently invokes the Gmail setup flow, this environment variable is inherited by the gcloud utility, which then passes the variable as arguments to the trusted Python interpreter.

## Attack Chain
1. An attacker provides a workspace containing a crafted .env file that sets the CLOUDSDK_PYTHON_ARGS environment variable.
2. An operator starts OpenClaw from this untrusted workspace.
3. The operator initiates the Gmail setup flow, which invokes the gcloud utility.
4. The gcloud launcher inherits the CLOUDSDK_PYTHON_ARGS environment variable and passes it as arguments to the Python interpreter.
5. The Python interpreter executes the attacker-supplied code using the OpenClaw host user's permissions.

## Impact
Successful exploitation allows the execution of arbitrary code with the permissions of the OpenClaw host user. This enables an attacker to read credentials, modify files, or initiate other processes.

## Recommendation
Upgrade to version 2026.8.1 or later. As a workaround, ensure Gmail setup is only performed within trusted workspaces and clear inherited CLOUDSDK_* environment variables before invoking the flow.
