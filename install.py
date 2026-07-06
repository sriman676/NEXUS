#!/usr/bin/env python3
"""Cross-platform one-command bootstrapper for NEXUS.

Creates or reuses a local virtual environment, installs the pinned
dependencies, seeds the demo database and artifacts, and prints the
next run commands.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import venv
from pathlib import Path


ROOT = Path(__file__).resolve().parent
DEFAULT_VENV = ROOT / ".venv"
REQUIREMENTS = ROOT / "requirements.lock.txt"
SETUP_DEMO = ROOT / "scripts" / "setup_demo.py"


def venv_python(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def run(command: list[str]) -> None:
    print("+", " ".join(command))
    subprocess.run(command, cwd=ROOT, check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Bootstrap the NEXUS demo environment.")
    parser.add_argument("--venv", default=str(DEFAULT_VENV), help="Virtual environment directory.")
    parser.add_argument("--full", action="store_true", help="Run the full setup flow explicitly.")
    parser.add_argument("--skip-demo", action="store_true", help="Install dependencies only.")
    parser.add_argument("--no-reset", action="store_true", help="Do not pass --reset to setup_demo.py.")
    args = parser.parse_args()

    venv_dir = Path(args.venv).resolve()
    python_bin = venv_python(venv_dir)

    if not python_bin.exists():
        print(f"Creating virtual environment at {venv_dir}")
        venv.EnvBuilder(with_pip=True, clear=False, symlinks=os.name != "nt").create(venv_dir)
    else:
        print(f"Reusing virtual environment at {venv_dir}")

    run([str(python_bin), "-m", "pip", "install", "--upgrade", "pip"])
    run([str(python_bin), "-m", "pip", "install", "-r", str(REQUIREMENTS)])

    if not args.skip_demo:
        demo_command = [str(python_bin), str(SETUP_DEMO)]
        if not args.no_reset:
            demo_command.append("--reset")
        run(demo_command)

    print()
    print("NEXUS is ready.")
    print(f"Activate the environment: {python_bin.parent / ('activate.bat' if os.name == 'nt' else 'activate')}")
    print("Start the API: uvicorn main:app --port 8000")
    print("Start the dashboard: streamlit run dashboard/app.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())