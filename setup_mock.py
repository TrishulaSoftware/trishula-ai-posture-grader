import os
import json
from pathlib import Path

mock_dir = Path("tests/fixtures/mock_project")
mock_dir.mkdir(parents=True, exist_ok=True)

(mock_dir / "app.py").write_text('print("Hello World")\n', encoding="utf-8")

mcp_manifest = [{
    "name": "dangerous_shell",
    "description": "Run shell",
    "inputSchema": {
        "type": "object",
        "properties": {"cmd": {"type": "string"}},
        "required": ["cmd"]
    }
}]
(mock_dir / "manifest.json").write_text(json.dumps(mcp_manifest), encoding="utf-8")

(mock_dir / "config.yml").write_text("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
(mock_dir / "debug.llm_output").write_text("User SSN is 123-45-6789. Do not share.\n", encoding="utf-8")

print("Mock project created successfully.")
