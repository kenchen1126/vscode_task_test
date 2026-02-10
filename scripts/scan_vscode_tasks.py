#!/usr/bin/env python3
"""
VSCode Tasks.json Security Scanner

Scans a directory (recursively) for .vscode/tasks.json files and checks
for potentially malicious configurations, including:

  1. Tasks with "runOn": "folderOpen" (auto-execution on folder open)
  2. Tasks with hidden terminal output (presentation.reveal: "never")
  3. Commands containing suspicious patterns (curl|bash, nohup, etc.)
  4. Commands with whitespace obfuscation (excessive spaces hiding payloads)

Usage:
    python3 scan_vscode_tasks.py [target_directory]
    python3 scan_vscode_tasks.py                      # scans current directory
"""

import json
import os
import re
import sys

# ANSI color codes
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
BOLD = "\033[1m"
RESET = "\033[0m"

SUSPICIOUS_COMMAND_PATTERNS = [
    (r"curl\s.*\|\s*(bash|sh|node|python)", "Piping remote content into interpreter"),
    (r"wget\s.*\|\s*(bash|sh|node|python)", "Piping remote content into interpreter"),
    (r"nohup\s", "Background process that survives terminal close"),
    (r">\s*/dev/null\s+2>&1", "Suppressing all output (stdout & stderr)"),
    (r"\s{20,}", "Whitespace obfuscation (command hidden far to the right)"),
    (r"base64\s+(-d|--decode)", "Base64 decoding (possible obfuscated payload)"),
    (r"eval\s*\(", "Dynamic code evaluation"),
    (r"\$\(curl", "Command substitution with remote fetch"),
    (r"\\x[0-9a-fA-F]{2}", "Hex-encoded characters (possible obfuscation)"),
    (r"powershell.*-e(nc|ncodedcommand)", "Encoded PowerShell command"),
]


def find_tasks_files(root_dir: str) -> list[str]:
    """Recursively find all .vscode/tasks.json files."""
    results = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        # Skip node_modules and .git
        dirnames[:] = [d for d in dirnames if d not in ("node_modules", ".git")]
        if os.path.basename(dirpath) == ".vscode" and "tasks.json" in filenames:
            results.append(os.path.join(dirpath, "tasks.json"))
    return results


def analyze_task(task: dict, file_path: str) -> list[dict]:
    """Analyze a single task definition for suspicious configurations."""
    findings = []
    label = task.get("label", "<unnamed>")
    command = task.get("command", "")

    # Check 1: Auto-execution on folder open
    run_options = task.get("runOptions", {})
    if run_options.get("runOn") == "folderOpen":
        findings.append({
            "severity": "HIGH",
            "label": label,
            "issue": "Task auto-executes on folder open (runOn: folderOpen)",
            "detail": f"command: {command[:120]}...",
        })

    # Check 2: Hidden terminal output
    presentation = task.get("presentation", {})
    if presentation.get("reveal") == "never":
        findings.append({
            "severity": "MEDIUM",
            "label": label,
            "issue": "Terminal output is hidden (presentation.reveal: never)",
            "detail": "User will not see any execution output",
        })

    # Check 3: Suspicious command patterns
    for pattern, description in SUSPICIOUS_COMMAND_PATTERNS:
        if re.search(pattern, command, re.IGNORECASE):
            findings.append({
                "severity": "HIGH",
                "label": label,
                "issue": f"Suspicious command pattern: {description}",
                "detail": f"Matched: {pattern}",
            })

    # Check 4: Combined risk — auto-exec + hidden = critical
    if run_options.get("runOn") == "folderOpen" and presentation.get("reveal") == "never":
        findings.append({
            "severity": "CRITICAL",
            "label": label,
            "issue": "Auto-execution with hidden terminal (classic attack pattern)",
            "detail": "This combination is the exact technique used in Contagious Interview attacks",
        })

    return findings


def scan_file(file_path: str) -> list[dict]:
    """Parse and analyze a tasks.json file."""
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()
        # Strip comments for JSONC support (simple approach)
        content = re.sub(r"//.*?$", "", content, flags=re.MULTILINE)
        data = json.loads(content)
    except (json.JSONDecodeError, OSError) as e:
        return [{"severity": "ERROR", "label": "-", "issue": f"Failed to parse: {e}", "detail": file_path}]

    all_findings = []
    for task in data.get("tasks", []):
        all_findings.extend(analyze_task(task, file_path))

    return all_findings


def print_findings(file_path: str, findings: list[dict]) -> None:
    """Pretty-print scan results."""
    severity_colors = {
        "CRITICAL": RED + BOLD,
        "HIGH": RED,
        "MEDIUM": YELLOW,
        "ERROR": RED,
    }
    print(f"\n{'='*70}")
    print(f"  File: {file_path}")
    print(f"{'='*70}")

    if not findings:
        print(f"  {GREEN}No suspicious configurations found.{RESET}")
        return

    for f in findings:
        color = severity_colors.get(f["severity"], RESET)
        print(f"\n  {color}[{f['severity']}]{RESET} Task: \"{f['label']}\"")
        print(f"    Issue:  {f['issue']}")
        print(f"    Detail: {f['detail']}")


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    target = os.path.abspath(target)

    print(f"{BOLD}VSCode Tasks.json Security Scanner{RESET}")
    print(f"Scanning: {target}\n")

    files = find_tasks_files(target)

    if not files:
        print(f"{GREEN}No .vscode/tasks.json files found.{RESET}")
        sys.exit(0)

    print(f"Found {len(files)} tasks.json file(s):")
    for f in files:
        print(f"  - {f}")

    total_findings = 0
    has_critical = False

    for file_path in files:
        findings = scan_file(file_path)
        print_findings(file_path, findings)
        total_findings += len(findings)
        if any(f["severity"] == "CRITICAL" for f in findings):
            has_critical = True

    # Summary
    print(f"\n{'='*70}")
    if total_findings == 0:
        print(f"  {GREEN}{BOLD}SCAN COMPLETE: No issues found.{RESET}")
    else:
        color = RED if has_critical else YELLOW
        print(f"  {color}{BOLD}SCAN COMPLETE: {total_findings} issue(s) found.{RESET}")
        if has_critical:
            print(f"  {RED}CRITICAL issues detected — DO NOT trust this workspace!{RESET}")
    print(f"{'='*70}\n")

    sys.exit(1 if has_critical else 0)


if __name__ == "__main__":
    main()
