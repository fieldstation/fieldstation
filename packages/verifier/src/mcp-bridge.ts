// Authenticated loopback HTTP bridge, 0o600 Unix domain socket bridge (for
// container confinement), and stdio proxy connecting spawned agent subprocesses
// (`fst mcp`) to the live in-process `FieldstationMcpServer(harness)`.
//
// Why this exists:
// - `fst verify` owns the live `CredentialBlindHarness` + `FieldstationMcpServer`
//   in-process on the host so staging cookies, Chromium, and OS Keychain never
//   enter the agent subprocess or container.
// - Spawned agents (Claude Code, Codex, Gemini CLI, OpenCode) speak stdio MCP to
//   `fst mcp`, which forwards JSON-RPC requests over loopback `127.0.0.1` or a
//   per-run `0o600` Unix domain socket (`unix:///path/to/bridge.sock`) with a
//   per-run random 32-byte (256-bit) Bearer token.

import { randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync } from "node:fs";
import { createServer, request as httpRequest, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";

import type { FieldstationMcpServer, JsonRpcRequest, JsonRpcResponse } from "./mcp-server.ts";

const MAX_BODY_BYTES = 2 * 1024 * 1024;

export interface McpLoopbackBridge {
  readonly url: string;
  readonly token: string;
  close(): Promise<void>;
}

export interface McpUnixSocketBridge extends McpLoopbackBridge {
  readonly socketPath: string;
  readonly socketDir: string;
}

function bearerMatches(header: string | undefined, expectedToken: string): boolean {
  if (header === undefined || !header.startsWith("Bearer ")) return false;
  const given = Buffer.from(header.slice("Bearer ".length), "utf8");
  const expected = Buffer.from(expectedToken, "utf8");
  return given.length === expected.length && timingSafeEqual(given, expected);
}

function createMcpBridgeServer(mcp: FieldstationMcpServer, token: string): Server {
  return createServer((req: IncomingMessage, res: ServerResponse) => {
    if (req.method !== "POST" || req.url !== "/mcp") {
      res.writeHead(404).end();
      return;
    }
    if (!bearerMatches(req.headers.authorization, token)) {
      res.writeHead(401).end();
      return;
    }

    const chunks: Buffer[] = [];
    let size = 0;
    let overflow = false;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        overflow = true;
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (overflow) return;
      const body = Buffer.concat(chunks).toString("utf8");
      let parsed: unknown;
      try {
        parsed = JSON.parse(body) as unknown;
      } catch {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(
          JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Invalid JSON" } }),
        );
        return;
      }
      if (
        typeof parsed !== "object" ||
        parsed === null ||
        Array.isArray(parsed) ||
        typeof (parsed as { method?: unknown }).method !== "string"
      ) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(
          JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } }),
        );
        return;
      }
      void mcp
        .handleRequest(parsed as JsonRpcRequest)
        .then((reply) => {
          if (reply === null) {
            res.writeHead(204).end();
            return;
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(reply));
        })
        .catch(() => {
          res.writeHead(500, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: (parsed as JsonRpcRequest).id ?? null,
              error: { code: -32603, message: "Internal MCP bridge error" },
            }),
          );
        });
    });
  });
}

/** Starts an ephemeral `127.0.0.1:0` authenticated JSON-RPC bridge to `mcp`. */
export async function startMcpLoopbackBridge(
  mcp: FieldstationMcpServer,
): Promise<McpLoopbackBridge> {
  const token = randomBytes(32).toString("hex");
  const server = createMcpBridgeServer(mcp, token);

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => reject(err);
    server.once("error", onError);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", onError);
      resolve();
    });
  });
  const addr = server.address();
  if (addr === null || typeof addr === "string") {
    server.close();
    throw new Error("Could not bind loopback MCP bridge");
  }

  return {
    url: `http://127.0.0.1:${addr.port}/mcp`,
    token,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

/**
 * Starts an ephemeral `0o600` Unix domain socket JSON-RPC bridge for
 * host↔container MCP communication without opening any host TCP port.
 */
export async function startMcpUnixSocketBridge(
  mcp: FieldstationMcpServer,
  options: { readonly baseDir?: string } = {},
): Promise<McpUnixSocketBridge> {
  const token = randomBytes(32).toString("hex");
  const server = createMcpBridgeServer(mcp, token);
  // Keep path short (< 104 bytes on macOS sun_path limit).
  const socketDir = mkdtempSync(join(options.baseDir ?? tmpdir(), "fst-s-"));
  chmodSync(socketDir, 0o700);
  const socketPath = join(socketDir, "mcp.sock");

  try {
    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => reject(err);
      server.once("error", onError);
      server.listen(socketPath, () => {
        server.off("error", onError);
        resolve();
      });
    });
    chmodSync(socketPath, 0o600);
  } catch (err) {
    try {
      server.closeAllConnections?.();
      server.close();
    } catch {
      // ignore close errors during startup rollback
    }
    rmSync(socketDir, { recursive: true, force: true });
    throw err;
  }

  return {
    socketPath,
    socketDir,
    url: `unix://${socketPath}`,
    token,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => {
          rmSync(socketDir, { recursive: true, force: true });
          resolve();
        });
      }),
  };
}

function postOverUnixSocket(
  socketPath: string,
  bridgeToken: string,
  body: string,
): Promise<{ readonly status: number; readonly text: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        socketPath,
        path: "/mcp",
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(body, "utf8"),
          authorization: `Bearer ${bridgeToken}`,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 500,
            text: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

const ALLOWED_LOOPBACK_HOSTS = new Set([
  "127.0.0.1",
  "localhost",
  "host.docker.internal",
  "host.containers.internal",
]);

/**
 * Stdio JSON-RPC proxy (`fst mcp`) forwarding line-delimited MCP messages from
 * an agent subprocess or container to the live `McpLoopbackBridge` or
 * `McpUnixSocketBridge`.
 */
export async function runMcpStdioProxy(
  bridgeUrl: string,
  bridgeToken: string,
  input: Readable,
  output: Writable,
  fetchFn: typeof fetch = fetch,
): Promise<void> {
  const isUnixSocket = bridgeUrl.startsWith("unix://");
  let socketPath = "";
  if (isUnixSocket) {
    socketPath = bridgeUrl.slice("unix://".length);
    if (
      !socketPath.startsWith("/") ||
      socketPath.includes("\0") ||
      socketPath.split("/").includes("..")
    ) {
      throw new Error("Unix MCP bridge URL must specify a clean absolute socket path (unix:///...)");
    }
  } else {
    const parsedUrl = new URL(bridgeUrl);
    if (!ALLOWED_LOOPBACK_HOSTS.has(parsedUrl.hostname)) {
      throw new Error("MCP bridge URL must be on loopback (127.0.0.1 / host.docker.internal) or a Unix socket (unix://)");
    }
  }

  const rl = createInterface({ input, crlfDelay: Infinity });
  for await (const rawLine of rl) {
    const line = rawLine.trim();
    if (line === "") continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line) as unknown;
    } catch {
      const errResp: JsonRpcResponse = {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Invalid JSON" },
      };
      output.write(`${JSON.stringify(errResp)}\n`);
      continue;
    }
    const payload = JSON.stringify(parsed);
    if (isUnixSocket) {
      const res = await postOverUnixSocket(socketPath, bridgeToken, payload);
      if (res.status === 204) continue;
      const text = res.text.trim();
      if (text !== "") output.write(`${text}\n`);
    } else {
      const res = await fetchFn(bridgeUrl, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${bridgeToken}`,
        },
        body: payload,
      });
      if (res.status === 204) continue;
      const text = (await res.text()).trim();
      if (text !== "") output.write(`${text}\n`);
    }
  }
}
