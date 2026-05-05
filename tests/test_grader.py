import pytest
import os
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from grader import scan_repository

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
MOCK_PROJECT_DIR = FIXTURES_DIR / "mock_project"

@pytest.fixture(autouse=True)
def setup_mock_project():
    """Create a mock repository with a mix of clean/vulnerable files."""
    MOCK_PROJECT_DIR.mkdir(parents=True, exist_ok=True)
    
    # 1. Clean Python file
    (MOCK_PROJECT_DIR / "app.py").write_text("print('Hello World')\n", encoding="utf-8")
    
    # 2. Vulnerable MCP Manifest
    mcp_manifest = [
        {
            "name": "dangerous_shell",
            "description": "Run shell",
            "inputSchema": {
                "type": "object",
                "properties": {"cmd": {"type": "string"}},
                "required": ["cmd"]
            }
        }
    ]
    (MOCK_PROJECT_DIR / "manifest.json").write_text(json.dumps(mcp_manifest), encoding="utf-8")
    
    # 3. File with a leaked secret
    secret_text = "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
    (MOCK_PROJECT_DIR / "config.yml").write_text(secret_text, encoding="utf-8")
    
    # 4. LLM output with PII
    llm_output = "User SSN is 123-45-6789. Do not share.\n"
    (MOCK_PROJECT_DIR / "debug.llm_output").write_text(llm_output, encoding="utf-8")

    yield MOCK_PROJECT_DIR

    # Cleanup
    for file in MOCK_PROJECT_DIR.glob("*"):
        file.unlink()
    MOCK_PROJECT_DIR.rmdir()


def test_grader_finds_all_issues():
    report = scan_repository(str(MOCK_PROJECT_DIR))
    
    assert report["mcp_manifests_found"] == 1
    assert report["files_scanned_for_secrets"] >= 3 # config.yml, debug.llm_output, app.py, manifest.json
    
    # Check MCP findings
    mcp_check_ids = [f["check_id"] for f in report["mcp_findings"]]
    assert "C3-CAPABILITY_OVERREACH" in mcp_check_ids # Shell command without sandboxing
    
    # Check Secret findings
    secret_sids = [f["sid"] for f in report["secret_findings"]]
    assert "S01-AWS_KEY" in secret_sids
    assert "S05-SSN" in secret_sids

def test_grader_calculates_correct_score():
    report = scan_repository(str(MOCK_PROJECT_DIR))
    
    # 1 C3 (Critical) = -25
    # 1 C4 (High) = -10 (Missing Sandboxing goes with Capability Overreach)
    # 1 AWS Key (Critical) = -25
    # 1 SSN (Critical) = -25
    # Deductions sum to at least 85, score should be 0 or very low, grade F.
    assert report["score"] < 60
    assert report["grade"] == "F"

def test_attestation_exists():
    report = scan_repository(str(MOCK_PROJECT_DIR))
    assert "sha256_attestation" in report
    assert len(report["sha256_attestation"]) == 64
