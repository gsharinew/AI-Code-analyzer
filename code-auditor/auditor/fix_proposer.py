# auditor/fix_proposer.py

import difflib
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional
from anthropic import Anthropic

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class ProposedFix:
    file_path: str
    issue_description: str
    rule_id: str
    unified_diff: str
    explanation: str


# ---------------------------------------------------------------------------
# Code Fix Proposer Engine
# ---------------------------------------------------------------------------

class CodeFixProposer:
    """Generates proposed code fixes as unified Git diffs without modifying files."""

    def __init__(self, model: str = "claude-3-7-sonnet-20250219", api_key: Optional[str] = None):
        self.client = Anthropic(api_key=api_key) if api_key else Anthropic()
        self.model = model

    def propose_fix(self, repo_path: str, finding: Dict[str, Any]) -> Optional[ProposedFix]:
        """Proposes a code fix for a single static analysis finding."""
        file_path = finding.get("file_path", "")
        full_path = Path(repo_path) / file_path

        if not full_path.exists():
            return None

        original_code = full_path.read_text(encoding="utf-8", errors="ignore")
        line_num = finding.get("line", 1)
        rule_id = finding.get("rule_id", "unknown-rule")
        message = finding.get("message", "Issue detected")

        prompt = f"""You are a senior software security and quality engineer.

Target File: `{file_path}`
Flagged Issue at Line {line_num}:
- Tool/Rule: {rule_id}
- Description: {message}

File Content:
```python
{original_code}
```

Please propose a concrete code fix that addresses the issue while preserving the rest of the file. Return your response as:
1. A brief explanation of the fix.
2. The corrected code block in Python fenced markdown.
"""

        response = self.client.messages.create(
            model=self.model,
            max_tokens=4096,
            messages=[{"role": "user", "content": prompt}],
        )

        raw_output = response.content[0].text
        proposed_code, explanation = self._extract_code_and_explanation(raw_output)

        diff = self._create_unified_diff(original_code, proposed_code, file_path)
        if not diff.strip():
            return None

        return ProposedFix(
            file_path=file_path,
            issue_description=message,
            rule_id=rule_id,
            unified_diff=diff,
            explanation=explanation,
        )

    # -----------------------------------------------------------------------
    # Helper Utilities
    # -----------------------------------------------------------------------

    @staticmethod
    def _create_unified_diff(original: str, proposed: str, file_path: str) -> str:
        orig_lines = original.splitlines(keepends=True)
        prop_lines = proposed.splitlines(keepends=True)

        diff = difflib.unified_diff(
            orig_lines,
            prop_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            n=3,
        )
        return "".join(diff)

    @staticmethod
    def _extract_code_and_explanation(text: str) -> tuple[str, str]:
        if "```" in text:
            parts = text.split("```")
            if len(parts) < 2:
                return text.strip() + "\n", "Code fix proposed."

            code_block = parts[1]
            if "\n" in code_block:
                code_content = code_block.split("\n", 1)[1]
            else:
                code_content = code_block

            explanation = parts[2].strip() if len(parts) > 2 else "Code fix proposed."
            return code_content.strip() + "\n", explanation
        return text.strip() + "\n", "Code fix proposed."