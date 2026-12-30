// Raw CDP transport over Node 24's built-in WebSocket + local Chromium launcher.
// Zero external runtime dependencies (compliant with pnpm-workspace.yaml guardrails).

import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";

export type CdpEventListener = (
  params: Record<string, unknown>,
  sessionId?: string,
) => void;

/** Minimal CDP transport interface (mockable in-memory for deterministic tests). */
export interface CdpTransport {
  send(
    method: string,
    params?: Record<string, unknown>,
    sessionId?: string,
  ): Promise<Record<string, unknown>>;
  on(method: string, listener: CdpEventListener, sessionId?: string): void;
  close(): Promise<void>;
}

/** CDP methods that can expose raw session cookies or storage credentials (never exposed to agents). */
export const BLOCKED_AGENT_CDP_METHODS = new Set([
  "Network.getCookies",
  "Network.getAllCookies",
  "Storage.getCookies",
  "Network.getRequestPostData",
  "Fetch.getResponseBody",
  "Target.createTarget",
  "Browser.getVersion",
]);

/** Candidate Chromium/Chrome paths across macOS and Linux. */
const CHROMIUM_CANDIDATES: readonly string[] = [
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/Applications/Chromium.app/Contents/MacOS/Chromium",
  "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
  "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
  "/usr/bin/google-chrome",
  "/usr/bin/google-chrome-stable",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
];

const CHROMIUM_PATH_BINARIES: readonly string[] = [
  "chromium",
  "chromium-browser",
  "google-chrome",
  "google-chrome-stable",
];

const WINDOWS_CHROMIUM_RELATIVE_PATHS: readonly string[] = [
  "Google\\Chrome\\Application\\chrome.exe",
  "Microsoft\\Edge\\Application\\msedge.exe",
  "BraveSoftware\\Brave-Browser\\Application\\brave.exe",
  "Chromium\\Application\\chrome.exe",
];

const WINDOWS_PATH_BINARIES: readonly string[] = [
  "chrome.exe",
  "msedge.exe",
  "brave.exe",
  "chromium.exe",
];

function getEnvCaseInsensitive(
  env: Readonly<Record<string, string | undefined>>,
  ...names: readonly string[]
): string | undefined {
  for (const name of names) {
    const direct = env[name]?.trim();
    if (direct !== undefined && direct.length > 0) return direct;
  }
  const wanted = new Set(names.map((n) => n.toLowerCase()));
  for (const [k, v] of Object.entries(env)) {
    if (!wanted.has(k.toLowerCase())) continue;
    const trimmed = v?.trim();
    if (trimmed !== undefined && trimmed.length > 0) return trimmed;
  }
  return undefined;
}

/** Locates a local Chrome/Chromium binary without triggering browser downloads. */
export function findChromiumExecutable(
  override?: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
  options: {
    readonly platform?: string;
    readonly fileExists?: (path: string) => boolean;
  } = {},
): string | null {
  const platform = options.platform ?? process.platform;
  const checkExists = options.fileExists ?? existsSync;
  const candidates: (string | undefined)[] = [
    override?.trim(),
    getEnvCaseInsensitive(env, "FIELDSTATION_CHROME_PATH"),
    getEnvCaseInsensitive(env, "CHROME_PATH"),
  ];

  if (platform === "win32") {
    const roots = [
      getEnvCaseInsensitive(env, "ProgramFiles", "PROGRAMFILES"),
      getEnvCaseInsensitive(env, "ProgramFiles(x86)", "PROGRAMFILES(X86)"),
      getEnvCaseInsensitive(env, "LOCALAPPDATA", "LocalAppData"),
    ];
    for (const root of roots) {
      if (root === undefined) continue;
      const cleanRoot = root.replace(/^"(.*)"$/, "$1").replace(/[\\/]+$/, "");
      if (cleanRoot.length === 0) continue;
      for (const rel of WINDOWS_CHROMIUM_RELATIVE_PATHS) {
        candidates.push(`${cleanRoot}\\${rel}`);
      }
    }
    const pathEnv = getEnvCaseInsensitive(env, "PATH", "Path");
    if (pathEnv !== undefined) {
      for (const rawDir of pathEnv.split(";")) {
        const trimmedDir = rawDir.trim().replace(/^"(.*)"$/, "$1").replace(/[\\/]+$/, "");
        if (trimmedDir === "") continue;
        for (const bin of WINDOWS_PATH_BINARIES) {
          candidates.push(`${trimmedDir}\\${bin}`);
        }
      }
    }
  } else {
    candidates.push(...CHROMIUM_CANDIDATES);
    const pathEnv = env.PATH;
    if (typeof pathEnv === "string" && pathEnv.trim() !== "") {
      for (const dir of pathEnv.split(delimiter)) {
        const trimmedDir = dir.trim();
        if (trimmedDir === "") continue;
        for (const bin of CHROMIUM_PATH_BINARIES) {
          candidates.push(join(trimmedDir, bin));
        }
      }
    }
  }

  for (const path of candidates) {
    if (typeof path === "string" && path.length > 0 && checkExists(path)) {
      return path;
    }
  }
  return null;
}

export interface ChromeLaunchOptions {
  readonly executablePath?: string;
  readonly headless?: boolean;
  readonly startupTimeoutMs?: number;
  readonly sendTimeoutMs?: number;
}

/** Raw CDP transport connected to a sandboxed local Chromium instance over Node's WebSocket. */
export class ChromeCdpTransport implements CdpTransport {
  readonly #ws: WebSocket;
  readonly #proc: ChildProcess;
  readonly #userDataDir: string;
  readonly #sendTimeoutMs: number;
  #nextId = 1;
  readonly #pending = new Map<
    number,
    {
      readonly resolve: (value: Record<string, unknown>) => void;
      readonly reject: (err: Error) => void;
      readonly timer: NodeJS.Timeout;
    }
  >();
  readonly #listeners = new Map<string, CdpEventListener[]>();
  #wsClosed = false;
  #disposed = false;

  private constructor(
    ws: WebSocket,
    proc: ChildProcess,
    userDataDir: string,
    sendTimeoutMs: number,
  ) {
    this.#ws = ws;
    this.#proc = proc;
    this.#userDataDir = userDataDir;
    this.#sendTimeoutMs = sendTimeoutMs;

    this.#ws.addEventListener("message", (ev) => {
      let msg: {
        id?: number;
        result?: Record<string, unknown>;
        error?: { message?: string };
        method?: string;
        params?: Record<string, unknown>;
        sessionId?: string;
      };
      try {
        msg = JSON.parse(String(ev.data)) as typeof msg;
      } catch {
        return;
      }
      if (msg.id !== undefined) {
        const entry = this.#pending.get(msg.id);
        if (entry === undefined) return;
        this.#pending.delete(msg.id);
        clearTimeout(entry.timer);
        if (msg.error !== undefined) {
          entry.reject(new Error(msg.error.message ?? "CDP command failed"));
        } else {
          entry.resolve(msg.result ?? {});
        }
        return;
      }
      if (msg.method === undefined) return;
      const params = msg.params ?? {};
      const exactKey = `${msg.sessionId ?? ""}:${msg.method}`;
      for (const fn of this.#listeners.get(exactKey) ?? []) {
        fn(params, msg.sessionId);
      }
      for (const fn of this.#listeners.get(`*:${msg.method}`) ?? []) {
        fn(params, msg.sessionId);
      }
    });

    this.#ws.addEventListener("close", () => {
      this.#wsClosed = true;
      for (const entry of this.#pending.values()) {
        clearTimeout(entry.timer);
        entry.reject(new Error("CDP WebSocket closed"));
      }
      this.#pending.clear();
    });
  }

  /** Launches a sandboxed local Chromium process and attaches over CDP WebSocket. */
  static async launch(options: ChromeLaunchOptions = {}): Promise<ChromeCdpTransport> {
    const executable = findChromiumExecutable(options.executablePath);
    if (executable === null) {
      throw new Error(
        "No local Chrome or Chromium binary found; install Chrome/Chromium or set FIELDSTATION_CHROME_PATH",
      );
    }

    const userDataDir = mkdtempSync(join(tmpdir(), "fieldstation-chrome-"));
    const args = [
      ...(options.headless === false ? [] : ["--headless=new"]),
      "--remote-debugging-port=0",
      `--user-data-dir=${userDataDir}`,
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-background-networking",
      "--disable-component-update",
      "about:blank",
    ];
    // Never pass `--no-sandbox`: browser opens untrusted pages with Chromium's sandbox enabled.
    // Ignore stdout so an undrained pipe buffer can never deadlock Chromium.
    const proc = spawn(executable, args, { stdio: ["ignore", "ignore", "pipe"] });
    const timeoutMs = options.startupTimeoutMs ?? 15_000;
    const sendTimeoutMs = options.sendTimeoutMs ?? 30_000;

    let wsUrl: string;
    try {
      wsUrl = await new Promise<string>((resolve, reject) => {
        const timer = setTimeout(() => {
          cleanupListeners();
          reject(new Error(`Timed out waiting ${timeoutMs}ms for Chromium DevTools endpoint`));
        }, timeoutMs);
        let stderrBuf = "";
        const onStderr = (chunk: Buffer) => {
          stderrBuf += chunk.toString("utf8");
          if (stderrBuf.length > 32_768) stderrBuf = stderrBuf.slice(-16_384);
          const match = /DevTools listening on (ws:\/\/[^\s]+)/.exec(stderrBuf);
          if (match?.[1] !== undefined) {
            clearTimeout(timer);
            cleanupListeners();
            resolve(match[1]);
          }
        };
        const onError = (err: Error) => {
          clearTimeout(timer);
          cleanupListeners();
          reject(err);
        };
        const onExit = (code: number | null) => {
          clearTimeout(timer);
          cleanupListeners();
          reject(
            new Error(
              `Chromium exited early (code ${String(code)}): ${stderrBuf.trim().slice(0, 300)}`,
            ),
          );
        };
        const cleanupListeners = () => {
          proc.stderr?.off("data", onStderr);
          proc.off("error", onError);
          proc.off("exit", onExit);
          // Drain stderr passively so pipe buffer never blocks Chromium later.
          proc.stderr?.resume();
        };
        proc.stderr?.on("data", onStderr);
        proc.once("error", onError);
        proc.once("exit", onExit);
      });

      const ws = new WebSocket(wsUrl);
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("Timed out connecting to CDP WebSocket")), 5_000);
        ws.addEventListener(
          "open",
          () => {
            clearTimeout(timer);
            resolve();
          },
          { once: true },
        );
        ws.addEventListener(
          "error",
          () => {
            clearTimeout(timer);
            reject(new Error("Failed to connect to Chromium CDP WebSocket"));
          },
          { once: true },
        );
      });

      return new ChromeCdpTransport(ws, proc, userDataDir, sendTimeoutMs);
    } catch (err) {
      await terminateProcess(proc);
      rmSync(userDataDir, { recursive: true, force: true });
      throw err;
    }
  }

  send(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<Record<string, unknown>> {
    if (this.#wsClosed || this.#disposed || this.#ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error("CDP transport is closed"));
    }
    const id = this.#nextId++;
    const payload =
      sessionId === undefined ? { id, method, params } : { id, method, params, sessionId };
    return new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.#pending.delete(id);
        reject(new Error(`CDP command ${method} timed out after ${this.#sendTimeoutMs}ms`));
      }, this.#sendTimeoutMs);
      this.#pending.set(id, { resolve, reject, timer });
      this.#ws.send(JSON.stringify(payload));
    });
  }

  on(method: string, listener: CdpEventListener, sessionId = "*"): void {
    const key = `${sessionId}:${method}`;
    const list = this.#listeners.get(key) ?? [];
    list.push(listener);
    this.#listeners.set(key, list);
  }

  async close(): Promise<void> {
    if (this.#disposed) return;
    this.#disposed = true;
    if (!this.#wsClosed) {
      this.#wsClosed = true;
      try {
        this.#ws.close();
      } catch {
        // ignore
      }
    }
    await terminateProcess(this.#proc);
    rmSync(this.#userDataDir, { recursive: true, force: true });
  }
}

async function terminateProcess(proc: ChildProcess): Promise<void> {
  if (proc.exitCode !== null || proc.killed) return;
  await new Promise<void>((resolve) => {
    const forceTimer = setTimeout(() => {
      try {
        proc.kill("SIGKILL");
      } catch {
        // ignore
      }
      resolve();
    }, 3_000);
    proc.once("exit", () => {
      clearTimeout(forceTimer);
      resolve();
    });
    try {
      proc.kill("SIGTERM");
    } catch {
      clearTimeout(forceTimer);
      resolve();
    }
  });
}
