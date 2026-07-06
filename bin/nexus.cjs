#!/usr/bin/env node

const { spawnSync } = require("node:child_process");
const { existsSync } = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const installPy = path.join(root, "install.py");
const args = process.argv.slice(2);

if (args[0] === "full") {
  args.splice(0, 1, "--full");
}

function pickPython() {
  const candidates = process.platform === "win32"
    ? ["py", "python", "python3"]
    : ["python3", "python", "py"];

  for (const candidate of candidates) {
    const probe = spawnSync(candidate, ["--version"], { stdio: "ignore" });
    if (!probe.error && probe.status === 0) {
      return candidate;
    }
  }

  return null;
}

if (!existsSync(installPy)) {
  console.error("install.py was not found in the NEXUS repository root.");
  process.exit(1);
}

const python = pickPython();

if (!python) {
  console.error("No usable Python interpreter was found. Install Python 3.11+ and try again.");
  process.exit(1);
}

const result = spawnSync(python, [installPy, ...args], { cwd: root, stdio: "inherit" });

process.exit(result.status ?? 1);