import json
import shutil
import subprocess
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional


@dataclass
class Finding:
    tool: str
    rule_id: str
    file_path: str
    line: int
    severity: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    message: str
    snippet: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def run_cli_tool(cmd: List[str], cwd: str) -> Dict[str, Any]:
    binary_name = cmd[0]
    if not shutil.which(binary_name):
        return {
            "success": False,
            "error": f"Tool '{binary_name}' is not installed or not found in system PATH.",
            "stdout": "",
        }

    try:
        res = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        return {
            "success": True,
            "returncode": res.returncode,
            "stdout": res.stdout,
            "stderr": res.stderr,
        }
    except Exception as e:
        return {
            "success": False,
            "error": f"Failed to execute {binary_name}: {str(e)}",
            "stdout": "",
        }