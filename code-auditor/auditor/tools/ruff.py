import json
from typing import Any, Dict, List
from auditor.tools.base import Finding, run_cli_tool


def run_ruff(repo_path: str) -> Dict[str, Any]:
    cmd = ["ruff", "check", "--output-format=json", "."]
    exec_result = run_cli_tool(cmd, cwd=repo_path)

    if not exec_result["success"]:
        return {"status": "error", "message": exec_result.get("error")}

    findings: List[Dict[str, Any]] = []
    stdout = exec_result["stdout"].strip()

    if stdout:
        try:
            raw_issues = json.loads(stdout)
            for issue in raw_issues:
                rule_code = issue.get("code", "")
                severity = "HIGH" if rule_code.startswith(("E9", "F8", "F7")) else "MEDIUM"

                finding = Finding(
                    tool="ruff",
                    rule_id=rule_code,
                    file_path=issue.get("filename", ""),
                    line=issue.get("location", {}).get("row", 1),
                    severity=severity,
                    message=issue.get("message", ""),
                    snippet=issue.get("noqa_row_text"),
                )
                findings.append(finding.to_dict())
        except json.JSONDecodeError as e:
            return {"status": "error", "message": f"Failed to parse Ruff JSON: {str(e)}"}

    return {
        "status": "success",
        "tool": "ruff",
        "total_findings": len(findings),
        "findings": findings,
    }