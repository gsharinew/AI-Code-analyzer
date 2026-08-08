import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional
from anthropic import Anthropic

from auditor.repo import RepoIngestionEngine, RepoSummary
from auditor.tools.gitleaks import run_gitleaks
from auditor.tools.ruff import run_ruff
from auditor.tools.semgrep import run_semgrep
from auditor.tools.schemas import AUDIT_TOOLS_SCHEMA

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are an expert AI Code Auditor specializing in application security, code quality, and software architecture.

Your task is to conduct a systematic, thorough audit of a repository and produce a prioritized, actionable Markdown Audit Report.

### Guidelines & Strategy:
1. **Initial Assessment**: Review the repository tree map and language breakdown provided in your first prompt.
2. **Execute Static Analysis Tools**: Run static analysis tools (`run_ruff`, `run_semgrep`, `run_gitleaks`) to discover automated findings.
3. **Inspect Findings**: When security or quality tools flag issues, use `read_file_lines` to examine surrounding code context before drawing conclusions.
4. **Synthesize Findings**: Eliminate false positives. Focus on genuine bugs, security risks, performance bottlenecks, or architectural debt.

### Final Audit Report Structure:
Present your report in Markdown:
- **Executive Summary**: High-level health score and key takeaways.
- **Critical & High Security Findings**: Vulnerabilities, secret exposure, or severe flaws with line numbers and proposed remediations.
- **Code Quality & Maintainability**: Lint errors, anti-patterns, complex functions, and dead code.
- **Dependency & Architecture Notes**: Strategic debt or structural risks.
- **Actionable Next Steps**: Prioritized list of fixes for developers.
"""


@dataclass
class AuditResult:
    report_markdown: str
    iterations_used: int
    tool_calls_executed: List[str]
    repo_summary: RepoSummary


class AuditorAgent:
    def __init__(
        self,
        model: str = "claude-3-7-sonnet-20250219",
        max_turns: int = 10,
        api_key: Optional[str] = None
    ):
        self.client = Anthropic(api_key=api_key) if api_key else Anthropic()
        self.model = model
        self.max_turns = max_turns

    def _execute_tool(self, tool_name: str, tool_args: Dict[str, Any], repo_path: str) -> Dict[str, Any]:
        try:
            if tool_name == "run_ruff":
                return run_ruff(tool_args.get("repo_path", repo_path))
            elif tool_name == "run_semgrep":
                config = tool_args.get("config", "p/default")
                return run_semgrep(tool_args.get("repo_path", repo_path), config=config)
            elif tool_name == "run_gitleaks":
                return run_gitleaks(tool_args.get("repo_path", repo_path))
            elif tool_name == "read_file_lines":
                rel_path = tool_args["relative_path"]
                full_path = Path(repo_path) / rel_path
                if not full_path.exists():
                    return {"status": "error", "message": f"File not found: {rel_path}"}
                
                lines = full_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                start = max(1, tool_args["start_line"])
                end = min(len(lines), tool_args["end_line"])
                selected = lines[start - 1 : end]
                
                return {
                    "status": "success",
                    "file_path": rel_path,
                    "start_line": start,
                    "end_line": end,
                    "content": "\n".join(selected)
                }
            else:
                return {"status": "error", "message": f"Unknown tool: {tool_name}"}
        except Exception as e:
            logger.exception(f"Error executing tool {tool_name}")
            return {"status": "error", "message": f"Tool execution crashed: {str(e)}"}

    def run_audit(self, repo_path: str) -> AuditResult:
        resolved_repo = str(Path(repo_path).resolve())
        ingestion_engine = RepoIngestionEngine(resolved_repo)
        repo_summary = ingestion_engine.build_summary()

        initial_user_prompt = f"""Target Repository: {resolved_repo}
Total Files: {repo_summary.total_files} | Total Token Count: {repo_summary.total_tokens:,}

Language Breakdown (Tokens):
{json.dumps(repo_summary.language_breakdown, indent=2)}

File Structure:
{repo_summary.formatted_tree}

Please initiate the repository audit using your static analysis tools. Inspect flagged vulnerabilities or code quality issues as needed, then synthesize your conclusions into the final Markdown report.
"""

        messages: List[Dict[str, Any]] = [
            {"role": "user", "content": initial_user_prompt}
        ]

        executed_tools: List[str] = []

        for turn in range(1, self.max_turns + 1):
            response = self.client.messages.create(
                model=self.model,
                max_tokens=4096,
                system=SYSTEM_PROMPT,
                tools=AUDIT_TOOLS_SCHEMA,
                messages=messages
            )

            messages.append({"role": "assistant", "content": response.content})

            if response.stop_reason == "end_turn":
                report_text = "".join([b.text for b in response.content if hasattr(b, "text")])
                return AuditResult(
                    report_markdown=report_text,
                    iterations_used=turn,
                    tool_calls_executed=executed_tools,
                    repo_summary=repo_summary
                )

            elif response.stop_reason == "tool_use":
                tool_results_content = []
                for block in response.content:
                    if block.type == "tool_use":
                        tool_name = block.name
                        tool_id = block.id
                        tool_args = block.input
                        
                        executed_tools.append(tool_name)
                        tool_output = self._execute_tool(tool_name, tool_args, resolved_repo)

                        tool_results_content.append({
                            "type": "tool_result",
                            "tool_use_id": tool_id,
                            "content": json.dumps(tool_output)
                        })

                messages.append({"role": "user", "content": tool_results_content})

        return AuditResult(
            report_markdown="# Audit Report (Incomplete)\n\n*Agent reached maximum iteration limit.*",
            iterations_used=self.max_turns,
            tool_calls_executed=executed_tools,
            repo_summary=repo_summary
        )