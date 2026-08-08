import json
from typing import Any, Dict, List
from auditor.tools.base import Finding, run_cli_tool


def run_semgrep(repo_path: str, config: str = "p/default") -> Dict[str, Any]:
    cmd = ["semgrep", "scan", f"--config={config}", "--json", "--quiet", "."]
    exec_result = run_cli_tool(cmd, cwd=repo_path)

    if not exec_result["success"]:
        return {"status": "error", "message": exec_result.get("error")}

    findings: List[Dict[str, Any]] = []
    stdout = exec_result["stdout"].strip()

    if stdout:
        try:
            raw_data = json.loads(stdout)
            results = raw_data.get("results", [])

            for res in results:
                extra = res.get("extra", {})
                raw_severity = extra.get("severity", "WARNING").upper()

                severity = "MEDIUM"
                if raw_severity == "ERROR":
                    severity = "HIGH"
                elif raw_severity == "INFO":
                    severity = "LOW"

                finding = Finding(
                    tool="semgrep",
                    rule_id=res.get("check_id", "semgrep-rule"),
                    file_path=res.get("path", ""),
                    line=res.get("start", {}).get("line", 1),
                    severity=severity,
                    message=extra.get("message", "").strip(),
                    snippet=extra.get("lines", "").strip(),
                )
                findings.append(finding.to_dict())
        except json.JSONDecodeError as e:
            return {"status": "error", "message": f"Failed to parse Semgrep JSON: {str(e)}"}

    return {
        "status": "success",
        "tool": "semgrep",
        "total_findings": len(findings),
        "findings": findings,
    }