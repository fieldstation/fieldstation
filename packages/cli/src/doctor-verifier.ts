// Local Verifier environment probes for `fst doctor`.
//
// Lazy-loaded by `doctor-command.ts` ONLY when `--ci` is NOT set so that
// `fst doctor --ci` never imports `@fieldstationsh/verifier` (AGENTS.md DAG).
// Strictly non-destructive: never reads, writes, or prints keyring secrets.

import { containsPersonalData, containsSecret } from "@fieldstationsh/github";
import {
  createSecretStore,
  findChromiumExecutable,
  resolveWindowsPowerShellExecutable,
  SECRET_HELPER_ENV_VAR,
  validateHelperExecutablePath,
  validateWindowsLocalAppData,
} from "@fieldstationsh/verifier";

import type { DoctorCheck, DoctorExec, DoctorRuntime } from "./doctor-command.ts";

const AGENT_CLIS = ["claude", "codex", "gemini"] as const;
const CONTAINER_RUNTIMES = ["docker", "podman"] as const;

function hasBinary(exec: DoctorExec, bin: string, env: Readonly<Record<string, string | undefined>>): boolean {
  const res = exec(bin, ["--version"], { env });
  return res.errorCode === undefined && res.status === 0;
}

function safePathForDisplay(p: string): string {
  return containsSecret(p) || containsPersonalData(p) ? "<redacted-path>" : p;
}

export function runVerifierDoctorChecks(options: {
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly platform: string;
  readonly exec: DoctorExec;
  readonly fileExists: (path: string) => boolean;
  readonly findChromium?: DoctorRuntime["findChromium"];
}): readonly DoctorCheck[] {
  const checks: DoctorCheck[] = [];

  // 1. Chromium binary detection (uses the exact same discovery as ChromeCdpTransport.launch())
  const chromiumPath =
    options.findChromium !== undefined
      ? options.findChromium(options.env)
      : findChromiumExecutable(undefined, options.env, {
          platform: options.platform,
          fileExists: options.fileExists,
        });

  if (chromiumPath !== null) {
    checks.push({
      group: "verifier",
      id: "chromium",
      status: "pass",
      required: false,
      detail: `Chromium binary found (${safePathForDisplay(chromiumPath)})`,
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

  // 2. Secret store / OS keyring backend availability (never reads or prints any stored secret,
  // and never invokes external user-presence helpers during `fst doctor`).
  const rawSecretHelper = options.env[SECRET_HELPER_ENV_VAR];
  if (rawSecretHelper !== undefined && rawSecretHelper.trim().length > 0) {
    let helperPath: string | null = null;
    try {
      helperPath = validateHelperExecutablePath(rawSecretHelper, SECRET_HELPER_ENV_VAR, options.platform);
    } catch {
      helperPath = null;
    }
    if (helperPath === null) {
      checks.push({
        group: "verifier",
        id: "keyring",
        status: "warn",
        required: false,
        detail: `${SECRET_HELPER_ENV_VAR} is invalid (must be an absolute executable path)`,
        fix: `Set ${SECRET_HELPER_ENV_VAR} to an absolute executable path or unset it to use the default OS keyring`,
      });
    } else if (options.fileExists(helperPath)) {
      const store = createSecretStore("doctor-probe", {
        env: options.env,
        platform: options.platform,
      });
      checks.push({
        group: "verifier",
        id: "keyring",
        status: "pass",
        required: false,
        detail: `${store.backend} configured via ${SECRET_HELPER_ENV_VAR} (${safePathForDisplay(helperPath)})`,
      });
    } else {
      checks.push({
        group: "verifier",
        id: "keyring",
        status: "warn",
        required: false,
        detail: `${SECRET_HELPER_ENV_VAR} target not found (${safePathForDisplay(helperPath)})`,
        fix: `Create or install the executable at ${safePathForDisplay(helperPath)}, or unset ${SECRET_HELPER_ENV_VAR}`,
      });
    }
  } else {
    const store = createSecretStore("doctor-probe", {
      env: options.env,
      platform: options.platform,
    });
    if (options.platform === "darwin") {
      const securityPath = "/usr/bin/security";
      const hasSecurity = options.fileExists(securityPath);
      const keychainProbe = hasSecurity ? options.exec(securityPath, ["default-keychain"], { env: options.env }) : null;
      if (hasSecurity && keychainProbe !== null && keychainProbe.errorCode === undefined && keychainProbe.status === 0) {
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
      if (probe.errorCode === undefined && probe.status === 0) {
        checks.push({
          group: "verifier",
          id: "keyring",
          status: "pass",
          required: false,
          detail: `${store.backend} available (${safePathForDisplay(tool)})`,
        });
      } else {
        checks.push({
          group: "verifier",
          id: "keyring",
          status: "warn",
          required: false,
          detail: `${store.backend} unavailable (${safePathForDisplay(tool)} not runnable)`,
          fix: "Install libsecret-tools (Debian/Ubuntu) or libsecret (Fedora)",
        });
      }
    } else if (options.platform === "win32") {
      const localAppData = validateWindowsLocalAppData(options.env, "win32");
      const psBin = resolveWindowsPowerShellExecutable(options.env, options.fileExists);
      if (localAppData === null) {
        checks.push({
          group: "verifier",
          id: "keyring",
          status: "warn",
          required: false,
          detail: `${store.backend} unavailable (LOCALAPPDATA is missing or not a local drive path)`,
          fix: `Ensure %LOCALAPPDATA% is set to a local drive path in your Windows session or configure ${SECRET_HELPER_ENV_VAR}`,
        });
      } else if (psBin === null) {
        checks.push({
          group: "verifier",
          id: "keyring",
          status: "warn",
          required: false,
          detail: `${store.backend} unavailable (powershell.exe not found in SystemRoot or PATH)`,
          fix: `Ensure Windows PowerShell (C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe) is installed, or configure ${SECRET_HELPER_ENV_VAR}`,
        });
      } else {
        const probe = options.exec(
          psBin,
          [
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.Security; [void][System.Security.Cryptography.ProtectedData]; [System.Security.Cryptography.DataProtectionScope]::CurrentUser",
          ],
          { env: options.env, timeoutMs: 15_000 },
        );
        if (
          probe.errorCode === undefined &&
          probe.status === 0 &&
          probe.stdout.trim() === "CurrentUser"
        ) {
          checks.push({
            group: "verifier",
            id: "keyring",
            status: "pass",
            required: false,
            detail: `${store.backend} available (${safePathForDisplay(psBin)})`,
          });
        } else {
          checks.push({
            group: "verifier",
            id: "keyring",
            status: "warn",
            required: false,
            detail: `${store.backend} unavailable (${safePathForDisplay(psBin)} could not load System.Security DPAPI)`,
            fix: `Ensure Windows PowerShell with .NET System.Security is available, or configure ${SECRET_HELPER_ENV_VAR}`,
          });
        }
      }
    } else {
      checks.push({
        group: "verifier",
        id: "keyring",
        status: "warn",
        required: false,
        detail: `OS keyring backend ${store.backend}`,
        fix: `Local credential storage requires macOS Keychain, Linux libsecret, Windows DPAPI, or ${SECRET_HELPER_ENV_VAR}`,
      });
    }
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

  // 4. Container runtime (docker / podman) — verifies daemon liveness (`info`) to match `fst verify --container`
  const readyRuntimes: string[] = [];
  const stoppedRuntimes: string[] = [];
  for (const bin of CONTAINER_RUNTIMES) {
    if (!hasBinary(options.exec, bin, options.env)) continue;
    const info = options.exec(bin, ["info"], { env: options.env });
    if (info.errorCode === undefined && info.status === 0) {
      readyRuntimes.push(bin);
    } else {
      stoppedRuntimes.push(bin);
    }
  }
  if (readyRuntimes.length > 0) {
    checks.push({
      group: "verifier",
      id: "container",
      status: "pass",
      required: false,
      detail: `Container runtime ready: ${readyRuntimes.join(", ")}`,
    });
  } else if (stoppedRuntimes.length > 0) {
    checks.push({
      group: "verifier",
      id: "container",
      status: "warn",
      required: false,
      detail: `Container CLI found (${stoppedRuntimes.join(", ")}), but daemon is not running`,
      fix: `Start ${stoppedRuntimes[0]!} daemon before running \`fst verify --container\``,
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
