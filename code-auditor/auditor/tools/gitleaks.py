import json
import os
import tempfile
from typing import Any, Dict, List
from auditor.tools.base import Finding, run_cli_tool


def run_gitleaks(repo_path: str) -> Dict[str, Any]:
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp_file:
        report_path = tmp_file.name

    try:
        cmd = [
            "gitleaks",
            "detect",
            "--source=.",
            "--no-git",
            f"--report-path={report_path}",
            "--report-format=json",
            "--exit-code=0",
        ]
        exec_result = run_cli_tool(cmd, cwd=repo_path)

        if not exec_result["success"]:
            return {"status": "error", "message": exec_result.get("error")}

        findings: List[Dict[str, Any]] = []

        if os.path.exists(report_path) and os.path.getsize(report_path) > 0:
            with open(report_path, "r", encoding="utf-8") as f:
                raw_leaks = json.load(f)

            for leak in raw_leaks:
                finding = Finding(
                    tool="gitleaks",
                    rule_id=leak.get("RuleID", "hardcoded-secret"),
                    file_path=leak.get("File", ""),
                    line=leak.get("StartLine", 1),
                    severity="CRITICAL",
                    message=f"Exposed Secret detected: {leak.get('Description', 'Hardcoded secret')}",
                    snippet=f"Match snippet: {leak.get('Match', '')[:30]}...",
                )
                findings.append(finding.to_dict())

        return {
            "status": "success",
            "tool": "gitleaks",
            "total_findings": len(findings),
            "findings": findings,
        }
    finally:
        if os.path.exists(report_path):
            os.remove(report_path)