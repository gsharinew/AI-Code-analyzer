import ast
import difflib
import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

try:
    from anthropic import Anthropic
except Exception:  # pragma: no cover - fallback for environments without the SDK
    Anthropic = None

from auditor.repo import RepoSummary

logger = logging.getLogger(__name__)


@dataclass
class DocDiffResult:
    target_file: str
    doc_type: str
    has_changes: bool
    unified_diff: str
    original_content: str
    proposed_content: str
    explanation: str


class DocGeneratorEngine:
    def __init__(self, model: str = "claude-3-7-sonnet-20250219", api_key: Optional[str] = None):
        self.model = model
        self.client = None
        if Anthropic is not None:
            try:
                self.client = Anthropic(api_key=api_key) if api_key else Anthropic()
            except Exception:  # pragma: no cover - defensive fallback
                self.client = None

    @staticmethod
    def create_unified_diff(original: str, proposed: str, file_path: str) -> str:
        orig_lines = original.splitlines(keepends=True)
        prop_lines = proposed.splitlines(keepends=True)

        if orig_lines and not orig_lines[-1].endswith("\n"):
            orig_lines[-1] += "\n"
        if prop_lines and not prop_lines[-1].endswith("\n"):
            prop_lines[-1] += "\n"

        diff = difflib.unified_diff(
            orig_lines,
            prop_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            n=3,
        )
        return "".join(diff)

    def _extract_code_and_explanation(self, raw_output: str, expected_language: str) -> tuple[str, str]:
        text = (raw_output or "").strip()
        if not text:
            return "", ""

        fenced_blocks = re.findall(rf"```(?:{expected_language}|\w+)?\s*(.*?)```", text, re.S)
        if fenced_blocks:
            code = fenced_blocks[0].strip()
            explanation = text.replace(fenced_blocks[0], "", 1).strip()
            explanation = re.sub(r"```(?:\w+)?", "", explanation).strip()
            return code, explanation

        return text, ""

    def _call_model(self, prompt: str) -> str:
        if not self.client:
            return ""

        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=4096,
                messages=[{"role": "user", "content": prompt}],
            )
            return "".join(
                getattr(block, "text", "")
                for block in getattr(response, "content", [])
                if getattr(block, "type", None) != "tool_use"
            )
        except Exception as exc:  # pragma: no cover - defensive fallback
            logger.warning("LLM call failed: %s", exc)
            return ""

    def update_readme(self, repo_summary: RepoSummary) -> DocDiffResult:
        readme_path = Path(repo_summary.root_path) / "README.md"
        existing_readme = readme_path.read_text(encoding="utf-8", errors="ignore") if readme_path.exists() else ""

        repo_name = Path(repo_summary.root_path).name or "repository"
        prompt = f"""You are a technical documentation architect.

Repository Name: {repo_name}
Total Tokens: {repo_summary.total_tokens:,}

Languages Breakdown:
{json.dumps(repo_summary.language_breakdown, indent=2)}

File Structure:
{repo_summary.formatted_tree}

Existing README.md Content:
```markdown
{existing_readme if existing_readme else '(No existing README)'}
```

Write a polished README.md that summarizes the repository and provides setup guidance.
"""

        raw_output = self._call_model(prompt)
        proposed_readme = existing_readme
        explanation = "No documentation update needed."

        if raw_output:
            proposed_readme, explanation = self._extract_code_and_explanation(raw_output, "markdown")
            if not proposed_readme:
                proposed_readme = existing_readme
        elif not existing_readme:
            proposed_readme = (
                f"# {repo_name}\n\n"
                "## Overview\n\n"
                "This repository was generated or analyzed by the AI code auditor.\n\n"
                "## Structure\n\n"
                f"```text\n{repo_summary.formatted_tree or 'No files detected.'}\n```\n"
            )
            explanation = "Created a starter README for the repository."
        else:
            explanation = "Preserved the existing README content."

        diff_str = self.create_unified_diff(existing_readme, proposed_readme, "README.md")
        return DocDiffResult(
            target_file="README.md",
            doc_type="readme",
            has_changes=bool(diff_str.strip()),
            unified_diff=diff_str,
            original_content=existing_readme,
            proposed_content=proposed_readme,
            explanation=explanation,
        )

    def generate_architecture_doc(self, repo_summary: RepoSummary) -> DocDiffResult:
        target_path = "ARCHITECTURE.md"
        existing_content = ""
        existing_path = Path(repo_summary.root_path) / target_path
        if existing_path.exists():
            existing_content = existing_path.read_text(encoding="utf-8", errors="ignore")

        prompt = f"""You are a software architect.

Repository Name: {Path(repo_summary.root_path).name}
File Structure:
{repo_summary.formatted_tree}

Write a concise architecture overview in Markdown for this repository.
"""
        raw_output = self._call_model(prompt)
        proposed_content = existing_content
        explanation = "No architecture documentation update needed."

        if raw_output:
            proposed_content, explanation = self._extract_code_and_explanation(raw_output, "markdown")
        elif not existing_content:
            proposed_content = (
                f"# Architecture Overview\n\n"
                f"## Repository: {Path(repo_summary.root_path).name}\n\n"
                "This project is organized around modular, auditable components for scanning and documentation.\n"
            )
            explanation = "Created a starter architecture document."

        diff_str = self.create_unified_diff(existing_content, proposed_content, target_path)
        return DocDiffResult(
            target_file=target_path,
            doc_type="architecture",
            has_changes=bool(diff_str.strip()),
            unified_diff=diff_str,
            original_content=existing_content,
            proposed_content=proposed_content,
            explanation=explanation,
        )

    def add_missing_docstrings(self, repo_path: str, relative_file_path: str) -> Optional[DocDiffResult]:
        full_path = Path(repo_path) / relative_file_path
        if not full_path.exists() or full_path.suffix != ".py":
            return None

        original_code = full_path.read_text(encoding="utf-8", errors="ignore")

        try:
            tree = ast.parse(original_code)
        except SyntaxError:
            return None

        missing_nodes: List[ast.AST] = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and not ast.get_docstring(node):
                missing_nodes.append(node)

        if not missing_nodes:
            return None

        proposed_code = self._insert_docstrings(original_code, missing_nodes)
        diff_str = self.create_unified_diff(original_code, proposed_code, relative_file_path)
        explanation = f"Added docstrings for {len(missing_nodes)} missing Python definitions."

        return DocDiffResult(
            target_file=relative_file_path,
            doc_type="docstring",
            has_changes=bool(diff_str.strip()),
            unified_diff=diff_str,
            original_content=original_code,
            proposed_content=proposed_code,
            explanation=explanation,
        )

    @staticmethod
    def _insert_docstrings(source: str, nodes: List[ast.AST]) -> str:
        lines = source.splitlines(keepends=True)
        for node in sorted(nodes, key=lambda item: item.lineno, reverse=True):
            insert_line = node.body[0].lineno - 1 if getattr(node, "body", None) else node.lineno
            indent = " " * (node.col_offset + 4)
            docstring = f'{indent}"""{node.name}."""\n'
            if insert_line < len(lines):
                lines.insert(insert_line, docstring)
            else:
                lines.append(docstring)
        return "".join(lines)
