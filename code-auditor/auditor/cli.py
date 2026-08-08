import json
import logging
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax

from auditor.agent import AuditorAgent
from auditor.diff_audit import GitDiffEngine, filter_findings_by_diff
from auditor.doc_gen import DocGeneratorEngine
from auditor.fix_proposer import CodeFixProposer
from auditor.repo import RepoIngestionEngine
from auditor.tools.ruff import run_ruff
from auditor.tools.semgrep import run_semgrep

app = typer.Typer(
    name="auditor",
    help="AI-Powered Code Quality, Security Audit & Documentation Agent",
    add_completion=False,
)
console = Console()
logging.basicConfig(level=logging.WARNING)


@app.command(name="scan")
def scan(
    repo_path: str = typer.Option(".", "--repo", "-r", help="Path to repository root"),
    max_turns: int = typer.Option(10, "--max-turns", "-t", help="Maximum LLM iteration turns"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="File path to save Markdown audit report"),
    json_format: bool = typer.Option(False, "--json", help="Output summary as structured JSON"),
):
    """Run a full AI security, code quality, and maintainability audit on a repository."""
    resolved_path = str(Path(repo_path).resolve())

    if not json_format:
        console.print(Panel(f"[bold cyan]AI Code Auditor[/bold cyan]\nTarget: [yellow]{resolved_path}[/yellow]", expand=False))

    agent = AuditorAgent(max_turns=max_turns)
    result = agent.run_audit(resolved_path)

    if json_format:
        output_data = {
            "target_repo": resolved_path,
            "iterations_used": result.iterations_used,
            "tools_executed": result.tool_calls_executed,
            "total_files": result.repo_summary.total_files,
            "total_tokens": result.repo_summary.total_tokens,
            "report_markdown": result.report_markdown,
        }
        typer.echo(json.dumps(output_data, indent=2))
        return

    console.print(Panel(result.report_markdown, title="Audit Report Summary", border_style="blue"))

    if output:
        output_path = Path(output)
        output_path.write_text(result.report_markdown, encoding="utf-8")
        console.print(f"\n[bold green]✔[/bold green] Saved report to [yellow]{output_path}[/yellow]")


@app.command(name="diff-scan")
def diff_scan(
    repo_path: str = typer.Option(".", "--repo", "-r", help="Path to repository root"),
    target_branch: str = typer.Option("main", "--branch", "-b", help="Target branch to diff against"),
    propose_fixes: bool = typer.Option(False, "--propose-fixes", help="Generate code fix patches for findings"),
):
    """Run an incremental, diff-only audit against modified PR files."""
    resolved_path = str(Path(repo_path).resolve())
    console.print(f"[bold cyan]Incremental PR Audit Engine[/bold cyan] (Diff against: [yellow]{target_branch}[/yellow])")

    diff_engine = GitDiffEngine(resolved_path, target_branch=target_branch)
    changed_files = diff_engine.get_changed_files()

    if not changed_files:
        console.print("[bold green]No modified files detected in diff.[/bold green]")
        return

    raw_findings = run_semgrep(resolved_path).get("findings", []) + run_ruff(resolved_path).get("findings", [])
    diff_findings = filter_findings_by_diff(raw_findings, changed_files)

    console.print(f"Audit Findings on Changed Lines: [bold red]{len(diff_findings)}[/bold red]")

    if propose_fixes and diff_findings:
        console.print("\n[bold blue]🔧 Generating Code Fix Proposals...[/bold blue]\n")
        proposer = CodeFixProposer()

        for finding in diff_findings[:3]:
            fix = proposer.propose_fix(resolved_path, finding)
            if fix:
                console.print(Panel(
                    Syntax(fix.unified_diff, "diff", theme="monokai"),
                    title=f"Proposed Patch: {fix.file_path} ({fix.rule_id})",
                    subtitle=fix.explanation,
                ))


@app.command(name="docs")
def generate_docs(
    repo_path: str = typer.Option(".", "--repo", "-r", help="Path to repository root"),
    target: str = typer.Option("readme", "--target", "-t", help="Doc target: 'readme', 'architecture', or file path"),
    apply: bool = typer.Option(False, "--apply", help="Apply proposed diff directly to target files"),
):
    """Generate or update documentation (README, Architecture, Docstrings) as Git diffs."""
    resolved_path = str(Path(repo_path).resolve())
    doc_engine = DocGeneratorEngine()

    diff_result = None

    if target.lower() == "readme":
        ingestor = RepoIngestionEngine(resolved_path)
        summary = ingestor.build_summary()
        diff_result = doc_engine.update_readme(summary)
    elif target.lower() in ("arch", "architecture"):
        ingestor = RepoIngestionEngine(resolved_path)
        summary = ingestor.build_summary()
        diff_result = doc_engine.generate_architecture_doc(summary)
    else:
        diff_result = doc_engine.add_missing_docstrings(resolved_path, target)

    if not diff_result or not diff_result.has_changes:
        console.print("[bold yellow]No documentation updates required.[/bold yellow]")
        return

    syntax = Syntax(diff_result.unified_diff, "diff", theme="monokai", line_numbers=True)
    console.print(syntax)

    if apply:
        target_full_path = Path(resolved_path) / diff_result.target_file
        target_full_path.parent.mkdir(parents=True, exist_ok=True)
        target_full_path.write_text(diff_result.proposed_content, encoding="utf-8")
        console.print(f"\n[bold green]✔ Applied changes to {diff_result.target_file}[/bold green]")


if __name__ == "__main__":
    app()