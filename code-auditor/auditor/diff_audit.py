import logging
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple

logger = logging.getLogger(__name__)


@dataclass
class ChangedFile:
    relative_path: str
    status: str
    changed_line_ranges: List[Tuple[int, int]]


class GitDiffEngine:
    def __init__(self, repo_path: str, target_branch: str = "main"):
        self.repo_path = str(Path(repo_path).resolve())
        self.target_branch = target_branch

    def get_changed_files(self) -> List[ChangedFile]:
        try:
            cmd = ["git", "diff", "--name-status", f"{self.target_branch}...HEAD"]
            res = subprocess.run(
                cmd, cwd=self.repo_path, capture_output=True, text=True, check=True
            )
        except Exception as e:
            logger.warning(f"Failed to run git diff: {e}")
            return []

        changed_files: List[ChangedFile] = []

        for line in res.stdout.splitlines():
            if not line.strip():
                continue
            parts = line.split(maxsplit=1)
            status, rel_path = parts[0][0], parts[1].strip()

            if status == "D":
                continue

            line_ranges = self._extract_changed_line_ranges(rel_path)
            changed_files.append(
                ChangedFile(
                    relative_path=rel_path,
                    status=status,
                    changed_line_ranges=line_ranges,
                )
            )

        return changed_files

    def _extract_changed_line_ranges(self, rel_path: str) -> List[Tuple[int, int]]:
        cmd = ["git", "diff", "-U0", f"{self.target_branch}...HEAD", "--", rel_path]
        res = subprocess.run(cmd, cwd=self.repo_path, capture_output=True, text=True, check=False)

        ranges: List[Tuple[int, int]] = []

        for line in res.stdout.splitlines():
            if line.startswith("@@"):
                try:
                    added_part = line.split("+")[1].split("@@")[0].strip()
                    if "," in added_part:
                        start, count = map(int, added_part.split(","))
                    else:
                        start, count = int(added_part), 1
                    
                    end = start + max(1, count) - 1
                    ranges.append((start, end))
                except Exception:
                    continue

        return ranges


def filter_findings_by_diff(
    findings: List[Dict[str, Any]], changed_files: List[ChangedFile]
) -> List[Dict[str, Any]]:
    diff_map: Dict[str, List[Tuple[int, int]]] = {
        cf.relative_path: cf.changed_line_ranges for cf in changed_files
    }

    filtered: List[Dict[str, Any]] = []

    for issue in findings:
        file_path = issue.get("file_path", "")
        line = issue.get("line", 1)

        matching_path = next((p for p in diff_map if file_path.endswith(p)), None)

        if matching_path:
            ranges = diff_map[matching_path]
            if not ranges or any(start <= line <= end for start, end in ranges):
                filtered.append(issue)

    return filtered