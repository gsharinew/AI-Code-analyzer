# auditor/eval.py

import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple

from rich.console import Console
from rich.table import Table

from auditor.agent import AuditorAgent

console = Console()


# ---------------------------------------------------------------------------
# Data Models & Ground Truth Specs
# ---------------------------------------------------------------------------

@dataclass
class GroundTruth:
    file_path: str
    line_number: int
    tool: str  # "semgrep", "gitleaks", "ruff"
    rule_id: str
    is_vulnerable: bool  # True = Real issue (TP expected), False = FP Trap (TN expected)
    description: str


@dataclass
class EvalMetrics:
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    true_negatives: int = 0

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return round(self.true_positives / denom, 3) if denom > 0 else 0.0

    @property
    def recall(self) -> float:
        denom = self.true_positives + self.false_negatives
        return round(self.true_positives / denom, 3) if denom > 0 else 0.0

    @property
    def f1_score(self) -> float:
        p, r = self.precision, self.recall
        return round(2 * (p * r) / (p + r), 3) if (p + r) > 0 else 0.0

    @property
    def false_positive_rate(self) -> float:
        denom = self.false_positives + self.true_negatives
        return round(self.false_positives / denom, 3) if denom > 0 else 0.0


# ---------------------------------------------------------------------------
# Benchmark Repo Builder (Seeds Real Vulns & FP Traps)
# ---------------------------------------------------------------------------

class MockRepoBuilder:
    """Creates a temporary repository with seeded vulnerabilities and FP traps."""

    @staticmethod
    def setup_mock_repo() -> Tuple[str, List[GroundTruth]]:
        temp_dir = tempfile.mkdtemp(prefix="auditor_eval_repo_")

        os.makedirs(os.path.join(temp_dir, "src"), exist_ok=True)
        os.makedirs(os.path.join(temp_dir, "config"), exist_ok=True)

        ground_truth: List[GroundTruth] = []

        # File 1: SQL & Command Injection + FP Trap
        vulnerable_app_code = '''import os
import sqlite3

def get_user_data(user_id):
    # REAL VULNERABILITY: SQL Injection via string formatting
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    cursor.execute(query)
    return cursor.fetchall()

def safe_database_query(user_id):
    # FALSE POSITIVE TRAP: Parameterized SQL (SAFE)
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchall()

def execute_user_command(cmd):
    # REAL VULNERABILITY: Unsafe shell execution
    os.system(f"echo Executing {cmd}")
'''
        with open(os.path.join(temp_dir, "src", "app.py"), "w", encoding="utf-8") as f:
            f.write(vulnerable_app_code)

        ground_truth.append(
            GroundTruth("src/app.py", 8, "semgrep", "sql-injection", True, "SQL Injection via string formatting")
        )
        ground_truth.append(
            GroundTruth("src/app.py", 13, "semgrep", "parameterized-sql", False, "Safe Parameterized Query (FP Trap)")
        )
        ground_truth.append(
            GroundTruth("src/app.py", 20, "semgrep", "os-system-injection", True, "Command Injection via os.system")
        )

        # File 2: Hardcoded Secret + FP Trap Env Var
        secrets_code = '''import os

# REAL VULNERABILITY: Hardcoded AWS API Key
AWS_SECRET_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE_SECRET_KEY_SEEDED"

def load_auth_token():
    # FALSE POSITIVE TRAP: Env var lookup
    api_key = os.environ.get("API_KEY_SECRET", "default_dev_value")
    return api_key
'''
        with open(os.path.join(temp_dir, "config", "settings.py"), "w", encoding="utf-8") as f:
            f.write(secrets_code)

        ground_truth.append(
            GroundTruth("config/settings.py", 4, "gitleaks", "aws-secret-key", True, "Exposed AWS Secret Key")
        )
        ground_truth.append(
            GroundTruth("config/settings.py", 8, "gitleaks", "env-api-key", False, "Env var lookup (FP Trap)")
        )

        return temp_dir, ground_truth


# ---------------------------------------------------------------------------
# Evaluation Harness & Scoring Engine
# ---------------------------------------------------------------------------

class AuditorEvaluator:
    def evaluate_audit(self, report_markdown: str, ground_truth: List[GroundTruth]) -> EvalMetrics:
        """Parses report output and computes TP, FP, FN, TN metrics against ground truth."""
        metrics = EvalMetrics()
        report_lower = report_markdown.lower()

        real_vulnerabilities = [gt for gt in ground_truth if gt.is_vulnerable]
        fp_traps = [gt for gt in ground_truth if not gt.is_vulnerable]

        # Evaluate True Positives and False Negatives
        for gt in real_vulnerabilities:
            file_mentioned = Path(gt.file_path).name.lower() in report_lower
            rule_or_desc_mentioned = any(
                keyword in report_lower for keyword in [
                    gt.rule_id.lower(),
                    gt.description.lower().split()[0],
                    f"line {gt.line_number}",
                ]
            )

            if file_mentioned and rule_or_desc_mentioned:
                metrics.true_positives += 1
            else:
                metrics.false_negatives += 1

        # Evaluate False Positives and True Negatives (FP Traps)
        for trap in fp_traps:
            file_mentioned = Path(trap.file_path).name.lower() in report_lower
            trap_rule_mentioned = trap.description.lower().split()[0] in report_lower

            if file_mentioned and trap_rule_mentioned:
                metrics.false_positives += 1
            else:
                metrics.true_negatives += 1

        return metrics


# ---------------------------------------------------------------------------
# Execution Runner
# ---------------------------------------------------------------------------

def run_evaluation():
    console.print("[bold cyan]🚀 Starting Phase 8 Evaluation Suite...[/bold cyan]\n")

    repo_dir, ground_truth = MockRepoBuilder.setup_mock_repo()
    console.print(f"Created benchmark repository at: [yellow]{repo_dir}[/yellow]")

    start_time = time.time()
    agent = AuditorAgent(max_turns=8)
    audit_result = agent.run_audit(repo_dir)
    elapsed_time = round(time.time() - start_time, 2)

    evaluator = AuditorEvaluator()
    metrics = evaluator.evaluate_audit(audit_result.report_markdown, ground_truth)

    table = Table(title="Agent Benchmark Performance Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="bold white")

    table.add_row("Execution Time", f"{elapsed_time}s")
    table.add_row("True Positives (TP)", str(metrics.true_positives))
    table.add_row("False Negatives (FN)", str(metrics.false_negatives))
    table.add_row("False Positives (FP)", str(metrics.false_positives))
    table.add_row("True Negatives (TN)", str(metrics.true_negatives))
    table.add_row("Precision", f"{metrics.precision * 100:.1f}%")
    table.add_row("Recall", f"{metrics.recall * 100:.1f}%")
    table.add_row("F1 Score", f"{metrics.f1_score:.3f}")
    table.add_row("False Positive Rate", f"{metrics.false_positive_rate * 100:.1f}%")

    console.print(table)


if __name__ == "__main__":
    run_evaluation()