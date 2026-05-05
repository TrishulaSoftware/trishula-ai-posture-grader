# trishula-ai-posture-grader

> **Unified Static Analysis for AI Agents and MCP Servers**

[![Tests](https://img.shields.io/badge/tests-3%2F3%20passing-brightgreen)](tests/)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

The Trishula AI Posture Grader orchestrates a comprehensive security scan across an entire AI agent repository, generating a unified A-F scorecard.

## Engines Included
1. **[trishula-mcp-scanner](../trishula-mcp-scanner)**: Audits Model Context Protocol (MCP) server definitions for injection vectors and sandboxing failures.
2. **[trishula-llm-secret-detector](../trishula-llm-secret-detector)**: Scans logs, outputs, and configs for leaked credentials, API keys, and PII.

## Usage

```bash
# Scan a target repository directory
python grader.py /path/to/ai/agent/repo

# Output JSON
python grader.py /path/to/ai/agent/repo --json

# Save Markdown Scorecard
python grader.py /path/to/ai/agent/repo --out scorecard.md
```

## Grading System
The grader aggregates findings and applies deductions to a baseline score of 100:
* **CRITICAL**: -25 points
* **HIGH**: -10 points
* **MEDIUM**: -5 points
* **LOW**: -1 point

| Score | Grade | Description |
|---|---|---|
| 95-100 | **A+** | Enterprise ready. Excellent security posture. |
| 90-94 | **A** | Strong posture. Minor defense-in-depth issues. |
| 80-89 | **B** | Acceptable. Review Medium findings. |
| 70-79 | **C** | Warning. High severity findings present. |
| 60-69 | **D** | Failing. Multiple High or Critical findings. |
| < 60 | **F** | Severely Compromised. Do not deploy. |

*By [Trishula Software](https://github.com/TrishulaSoftware)*
