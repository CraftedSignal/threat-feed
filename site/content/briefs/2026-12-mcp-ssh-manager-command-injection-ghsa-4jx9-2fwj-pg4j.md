---
brief_id: brief-2026-12-01-mcp-ssh-manager-command-injection-ghsa-4jx9-2fwj-pg4j
event_id: brief-2026-12-01-mcp-ssh-manager-command-injection-ghsa-4jx9-2fwj-pg4j
revision: 1
activity_at: "2026-12-01T09:45:58Z"
title: 'bvisible mcp-ssh-manager: Command injection in database helpers'
slug: 2026-12-mcp-ssh-manager-command-injection-ghsa-4jx9-2fwj-pg4j
description: The mcp-ssh-manager package is vulnerable to command injection in several database helper tools due to unsanitized input interpolation in shell-evaluated command strings.
date: "2026-12-01T09:45:58Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:bvisible:mcp_ssh_manager:*:*:*:*:*:*:*:*
vendors:
  - bvisible
products:
  - mcp-ssh-manager
cves:
  - id: CVE-2026-77383
    epss: 0.00733
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-4jx9-2fwj-pg4j
  - https://cveawg.mitre.org/api/cve/CVE-2026-77383
---

## Overview
Multiple database helper tools in mcp-ssh-manager (ssh_db_list, ssh_db_dump, ssh_db_import, and ssh_db_restore) contain command injection vulnerabilities. Versions prior to 3.6.7 interpolate caller-controlled values - including database, table, collection, file path, user, host, port, and password - directly into shell-evaluated command strings in src/database-manager.js without neutralization. The ssh_db_list tool is particularly significant as it remains available in readonly and restricted server security modes, bypassing the boundary those modes are intended to enforce.

## Attack Chain
An attacker capable of invoking a database tool with a crafted value containing shell metacharacters (e.g., $(...), backticks, ;, |, &&, or >) can achieve arbitrary command execution on the configured SSH target. This execution occurs under the account used by the MCP server.

## Impact
Successful exploitation allows an attacker to execute arbitrary commands on the target SSH server. The vulnerability enables attackers to bypass intended security boundaries in readonly or restricted modes via the ssh_db_list tool.

## Recommendation
Upgrade to version 3.6.7 or later, where a centralized shellQuote() function is applied to interpolated values across all database builders. If an upgrade is not immediately possible, disable the database tool group. Do not rely on readonly or restricted modes to contain callers that can reach the ssh_db_list tool.
