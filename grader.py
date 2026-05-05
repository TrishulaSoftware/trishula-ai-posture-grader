"""
Trishula AI Agent Posture Grader v1.0
=======================================
Orchestrates static analysis across an entire AI agent repository.
Aggregates findings from:
1. trishula-mcp-scanner (MCP server definitions)
2. trishula-llm-secret-detector (Logs, outputs, and configs)

Outputs a unified A-F Scorecard.
"""

import os
import json
import hashlib
import datetime
import subprocess
import sys
from pathlib import Path

# Add paths to our local tools so we can import them directly if needed,
# or we can run them via subprocess if they are installed.
# For maximum robustness in this environment, we'll try importing directly.
sys.path.insert(0, r"D:\Trishula-Infra\trishula-mcp-scanner")
sys.path.insert(0, r"D:\Trishula-Infra\trishula-llm-secret-detector")

try:
    from mcp_scanner import scan_mcp_manifest
    from secret_detector import scan_text as scan_secrets_text, generate_report as generate_secret_report
except ImportError:
    print("CRITICAL: trishula-mcp-scanner or trishula-llm-secret-detector modules not found.")
    sys.exit(1)

# ─────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────

# Files over this size (bytes) are skipped for secret scanning
MAX_FILE_SIZE = 5 * 1024 * 1024 

# Extensions to scan for secrets
SECRET_SCAN_EXTS = {".txt", ".json", ".md", ".log", ".yaml", ".yml", ".env", ".py", ".ts", ".js", ".llm_output"}

# ─────────────────────────────────────────────
# ORCHESTRATOR
# ─────────────────────────────────────────────

def is_mcp_manifest(data) -> bool:
    """Heuristic to determine if a JSON object is an MCP manifest."""
    if not isinstance(data, list):
        return False
    if not data:
        return False
    # Check if first item looks like a tool definition
    first = data[0]
    if isinstance(first, dict) and "name" in first and "description" in first:
        return True
    return False

def scan_repository(repo_path: str) -> dict:
    repo_path = Path(repo_path).resolve()
    
    overall_report = {
        "schema_version": "1.0",
        "scanner": "trishula-ai-posture-grader",
        "scan_date_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "target_repo": str(repo_path),
        "files_scanned_for_secrets": 0,
        "mcp_manifests_found": 0,
        "mcp_findings": [],
        "secret_findings": [],
        "summary": {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        },
        "score": 100,
        "grade": "A+"
    }

    print(f"[*] Starting Posture Grader on: {repo_path}")

    for root, dirs, files in os.walk(repo_path):
        # Skip git and cache dirs
        dirs[:] = [d for d in dirs if not d.startswith('.') and "__pycache__" not in d and "node_modules" not in d]
        
        for file in files:
            file_path = Path(root) / file
            
            # Skip massive files
            try:
                if file_path.stat().st_size > MAX_FILE_SIZE:
                    continue
            except FileNotFoundError:
                continue

            rel_path = file_path.relative_to(repo_path)
            ext = file_path.suffix.lower()

            # 1. MCP Manifest Detection
            if ext == ".json":
                try:
                    content = file_path.read_text(encoding="utf-8")
                    data = json.loads(content)
                    if is_mcp_manifest(data):
                        print(f"  [+] Found MCP Manifest: {rel_path}")
                        overall_report["mcp_manifests_found"] += 1
                        mcp_report = scan_mcp_manifest(data, source=str(rel_path))
                        
                        # Aggregate findings
                        for finding in mcp_report.get("findings", []):
                            finding["file"] = str(rel_path)
                            overall_report["mcp_findings"].append(finding)
                            sev = finding["severity"]
                            overall_report["summary"][sev] += 1
                            
                except Exception as e:
                    pass # Not JSON or unreadable

            # 2. Secret Detection
            if ext in SECRET_SCAN_EXTS or file.startswith(".env"):
                try:
                    content = file_path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    try:
                        content = file_path.read_text(encoding="utf-8-sig")
                    except Exception:
                        continue # Skip binary/unreadable
                
                overall_report["files_scanned_for_secrets"] += 1
                secret_findings = scan_secrets_text(content, source=str(rel_path))
                
                for f in secret_findings:
                    f_dict = {
                        "sid": f.sid,
                        "name": f.name,
                        "severity": f.severity,
                        "line": f.line_number,
                        "content": f.line_content,
                        "match": f.raw_match,
                        "file": str(rel_path)
                    }
                    overall_report["secret_findings"].append(f_dict)
                    overall_report["summary"][f.severity] += 1

    # Calculate final grade
    # Deductions: CRITICAL = -25, HIGH = -10, MEDIUM = -5, LOW = -1
    deduction = (
        (overall_report["summary"]["CRITICAL"] * 25) +
        (overall_report["summary"]["HIGH"] * 10) +
        (overall_report["summary"]["MEDIUM"] * 5) +
        (overall_report["summary"]["LOW"] * 1)
    )
    
    score = max(0, 100 - deduction)
    overall_report["score"] = score
    
    if score >= 95: grade = "A+"
    elif score >= 90: grade = "A"
    elif score >= 80: grade = "B"
    elif score >= 70: grade = "C"
    elif score >= 60: grade = "D"
    else: grade = "F"
    
    overall_report["grade"] = grade

    # Attestation
    attest_str = str(overall_report["summary"]) + str(overall_report["score"]) + str(overall_report["target_repo"])
    overall_report["sha256_attestation"] = hashlib.sha256(attest_str.encode()).hexdigest()

    return overall_report

def render_posture_markdown(report: dict) -> str:
    lines = [
        "# Trishula AI Agent Posture Grader — Scorecard",
        f"**Target:** `{report['target_repo']}`",
        f"**Scan Date:** {report['scan_date_utc']}",
        f"**Files Scanned for Secrets:** {report['files_scanned_for_secrets']}",
        f"**MCP Manifests Evaluated:** {report['mcp_manifests_found']}",
        f"**Attestation:** `{report['sha256_attestation']}`",
        "",
        f"## Overall Grade: {report['grade']} (Score: {report['score']}/100)",
        "",
        "### Finding Summary",
        "| Severity | Count |",
        "|---|---|",
        f"| CRITICAL | {report['summary']['CRITICAL']} |",
        f"| HIGH | {report['summary']['HIGH']} |",
        f"| MEDIUM | {report['summary']['MEDIUM']} |",
        f"| LOW | {report['summary']['LOW']} |",
        "",
        "---",
        "## MCP Vulnerabilities"
    ]

    if not report["mcp_findings"]:
        lines.append("*No MCP vulnerabilities detected.*")
    else:
        for f in report["mcp_findings"]:
            lines += [
                f"### [{f['severity']}] {f['check_id']} — `{f['tool']}`",
                f"**File:** `{f['file']}`",
                f"**Description:** {f['description']}",
                f"**Remediation:** {f['remediation']}",
                ""
            ]

    lines += ["---", "## Secret & PII Exfiltration Risks"]

    if not report["secret_findings"]:
        lines.append("*No hardcoded secrets or PII detected.*")
    else:
        for f in report["secret_findings"]:
            lines += [
                f"### [{f['severity']}] {f['sid']} — {f['name']}",
                f"**File:** `{f['file']}` (Line: {f['line']})",
                f"**Match (masked):** `{f['match']}`",
                f"**Context:** `{f['content']}`",
                ""
            ]

    lines += [
        "---",
        "*Posture Grader by [Trishula Software](https://github.com/TrishulaSoftware)*"
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="Trishula AI Agent Posture Grader")
    p.add_argument("target", help="Directory path to scan")
    p.add_argument("--json", action="store_true", help="Output JSON instead of Markdown")
    p.add_argument("--out", default=None, help="Save report to file")
    a = p.parse_args()

    target_dir = a.target
    if not os.path.isdir(target_dir):
        print(f"Error: Target '{target_dir}' is not a valid directory.")
        sys.exit(1)

    report = scan_repository(target_dir)
    output = json.dumps(report, indent=2) if a.json else render_posture_markdown(report)

    if a.out:
        Path(a.out).write_text(output, encoding="utf-8")
        print(f"[OK] Scorecard saved to -> {a.out}")
    else:
        print("\n" + output)
        
    if report["grade"] in ["D", "F"]:
        sys.exit(1)
