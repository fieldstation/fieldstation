// Local Verifier environment probes for `fst doctor`.
//
// Lazy-loaded by `doctor-command.ts` ONLY when `--ci` is NOT set so that
// `fst doctor --ci` never imports `@fieldstation/verifier` (AGENTS.md DAG).
// Strictly non-destructive: never reads, writes, or prints keyring secrets.

import { existsSync } from "node:fs";

import { createSecretStore, findChromiumExecutable } from "@fieldstation/verifier";

import type { DoctorCheck, DoctorExec, DoctorRuntime } from "./doctor-command.ts";

const AGENT_CLIS = ["claude", "codex", "gemini"] as const;
const CONTAINER_RUNTIMES = ["docker", "podman"] as const;

function hasBinary(exec: DoctorExec, bin: string, env: Readonly<Record<string, string | undefined>>): boolean {
  const res = exec(bin, ["--version"], { env });
  return res.errorCode !== "ENOENT" && res.status === 0;
}

function findChromiumOnPath(
  exec: DoctorExec,
  env: Readonly<Record<string, string | undefined>>,
): string | null {
  for (const candidate of ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable"]) {
    const res = exec("which", [candidate], { env });
    if (res.errorCode !== "ENOENT" && res.status === 0) {
      const found = res.stdout.trim().split(/\r?\n/)[0]?.trim();
      if (found) return found;
    }
  }
  return null;
}

export function runVerifierDoctorChecks(options: {
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly platform: string;
  readonly exec: DoctorExec;
  readonly fileExists: (path: string) => boolean;
  readonly findChromium?: DoctorRuntime["findChromium"];
}): readonly DoctorCheck[] {
  const checks: DoctorCheck[] = [];

  // 1. Chromium binary detection (zero browser downloads)
  const chromiumPath =
    options.findChromium !== undefined
      ? options.findChromium(options.env)
      : (findChromiumExecutable(undefined, options.env) ?? findChromiumOnPath(options.exec, options.env));

  if (chromiumPath !== null) {
    checks.push({
      group: "verifier",
      id: "chromium",
      status: "pass",
      required: false,
      detail: `Chromium binary found (${chromiumPath})`,
    });
  } else {
    checks.push({
      group: "verifier",
      id: "chromium",
      status: "warn",
      required: false,
      detail: "Chromium/Chrome binary not found (required for local fst verify)",
      fix: "Install Google Chrome or Chromium, or set FIELDSTATION_CHROME_PATH",
    });
  }

  // 2. OS keyring backend availability (never reads or prints any stored secret)
  const store = createSecretStore("doctor-probe", {
    env: options.env,
    platform: options.platform,
  });
  if (options.platform === "darwin") {
    const securityPath = "/usr/bin/security";
    const hasSecurity = options.fileExists(securityPath);
    const keychainProbe = hasSecurity ? options.exec(securityPath, ["default-keychain"], { env: options.env }) : null;
    if (hasSecurity && keychainProbe !== null && keychainProbe.errorCode !== "ENOENT" && keychainProbe.status === 0) {
      checks.push({
        group: "verifier",
        id: "keyring",
        status: "pass",
        required: false,
        detail: `${store.backend} available (${securityPath})`,
      });
    } else if (hasSecurity) {
      checks.push({
        group: "verifier",
        id: "keyring",
        status: "warn",
        required: false,
        detail: `${store.backend} binary found, but default keychain is unavailable or locked`,
        fix: "Unlock your macOS login keychain before running `fst creds`",
      });
    } else {
      checks.push({
        group: "verifier",
        id: "keyring",
        status: "warn",
        required: false,
        detail: `${store.backend} unavailable (${securityPath} not found)`,
        fix: "Ensure macOS Keychain CLI (/usr/bin/security) is available",
      });
    }
  } else if (options.platform === "linux") {
    const customTool = options.env.FIELDSTATION_SECRET_TOOL?.trim();
    const tool = customTool && customTool.startsWith("/") ? customTool : "secret-tool";
    const probe = options.exec(tool, ["--version"], { env: options.env });
    if (probe.errorCode !== "ENOENT") {
      checks.push({
        group: "verifier",
        id: "keyring",
        status: "pass",
        required: false,
        detail: `${store.backend} available (${tool})`,
      });
    } else {
      checks.push({
        group: "verifier",
        id: "keyring",
        status: "warn",
        required: false,
        detail: `${store.backend} unavailable (${tool} not installed)`,
        fix: "Install libsecret-tools (Debian/Ubuntu) or libsecret (Fedora)",
      });
    }
  } else {
    checks.push({
      group: "verifier",
      id: "keyring",
      status: "warn",
      required: false,
      detail: `OS keyring backend ${store.backend}`,
      fix: "Local credential storage requires macOS Keychain or Linux libsecret",
    });
  }

  // 3. Installed agent CLIs (claude, codex, gemini)
  const foundAgents = AGENT_CLIS.filter((bin) => hasBinary(options.exec, bin, options.env));
  if (foundAgents.length > 0) {
    checks.push({
      group: "verifier",
      id: "agents",
      status: "pass",
      required: false,
      detail: `Agent CLIs available: ${foundAgents.join(", ")}`,
    });
  } else {
    checks.push({
      group: "verifier",
      id: "agents",
      status: "warn",
      required: false,
      detail: "No supported agent CLIs found on PATH (claude, codex, gemini)",
      fix: "Install Claude Code (`claude`), Codex (`codex`), or Gemini CLI (`gemini`) for local `fst verify`",
    });
  }

  // 4. Container runtime (docker / podman) — optional
  const foundContainers = CONTAINER_RUNTIMES.filter((bin) => hasBinary(options.exec, bin, options.env));
  if (foundContainers.length > 0) {
    checks.push({
      group: "verifier",
      id: "container",
      status: "pass",
      required: false,
      detail: `Container runtime available: ${foundContainers.join(", ")}`,
    });
  } else {
    checks.push({
      group: "verifier",
      id: "container",
      status: "warn",
      required: false,
      detail: "No container runtime found (docker/podman optional)",
      fix: "Install Docker or Podman if you plan to use container confinement",
    });
  }

  return checks;
}

export const defaultVerifierFileExists = existsSync;
