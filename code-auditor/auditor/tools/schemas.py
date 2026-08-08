AUDIT_TOOLS_SCHEMA = [
    {
        "name": "run_ruff",
        "description": "Runs Ruff linter on Python code to identify code quality, syntax errors, and anti-patterns.",
        "input_schema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string", "description": "Path to the repository root directory."}
            },
            "required": ["repo_path"]
        }
    },
    {
        "name": "run_semgrep",
        "description": "Runs Semgrep SAST scanner to identify security vulnerabilities and OWASP Top 10 risks.",
        "input_schema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string", "description": "Path to the repository root directory."},
                "config": {"type": "string", "description": "Semgrep ruleset config (e.g., 'p/default', 'p/security-audit')."}
            },
            "required": ["repo_path"]
        }
    },
    {
        "name": "run_gitleaks",
        "description": "Scans the codebase for hardcoded secrets, private keys, and API tokens.",
        "input_schema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string", "description": "Path to the repository root directory."}
            },
            "required": ["repo_path"]
        }
    },
    {
        "name": "read_file_lines",
        "description": "Reads a specific line range from a file to inspect flagged code.",
        "input_schema": {
            "type": "object",
            "properties": {
                "relative_path": {"type": "string", "description": "Relative path to file from repo root."},
                "start_line": {"type": "integer", "description": "1-indexed starting line number."},
                "end_line": {"type": "integer", "description": "1-indexed ending line number."}
            },
            "required": ["relative_path", "start_line", "end_line"]
        }
    }
]