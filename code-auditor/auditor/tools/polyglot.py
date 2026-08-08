import json
from typing import Any, Dict, List
from auditor.tools.base import Finding, run_cli_tool


def run_eslint(repo_path: str) -> Dict[str, Any]:
    cmd = ["npx", "eslint", ".", "--format=json"]
    exec_result = run_cli_tool(cmd, cwd=repo_path)

    if not exec_result["success"]:
        return {"status": "error", "message": exec_result.get("error")}

    findings: List[Dict[str, Any]] = []
    stdout = exec_result["stdout"].strip()

    if stdout:
        try:
            reports = json.loads(stdout)
            for file_report in reports:
                file_path = file_report.get("filePath", "")
                for msg in file_report.get("messages", []):
                    severity = "HIGH" if msg.get("severity") == 2 else "MEDIUM"
                    finding = Finding(
                        tool="eslint",
                        rule_id=msg.get("ruleId") or "eslint-error",
                        file_path=file_path,
                        line=msg.get("line", 1),
                        severity=severity,
                        message=msg.get("message", ""),
                    )
                    findings.append(finding.to_dict())
        except json.JSONDecodeError as e:
            return {"status": "error", "message": f"Failed to parse ESLint JSON: {str(e)}"}

    return {
        "status": "success",
        "tool": "eslint",
        "total_findings": len(findings),
        "findings": findings,
    }