// Authenticated loopback HTTP bridge + stdio proxy connecting spawned agent
// subprocesses (`fst mcp`) to the live in-process `FieldstationMcpServer(harness)`.
//
// Why this exists:
// - `fst verify` owns the live `CredentialBlindHarness` + `FieldstationMcpServer`
//   in-process so credentials never enter the agent subprocess and sealed bundles
//   reflect every check/finding/limit reported by the agent.
// - Spawned agents (Claude Code, Codex, Gemini CLI, OpenCode) speak stdio MCP to
//   `fst mcp`, which forwards JSON-RPC requests over loopback `127.0.0.1` with a
//   per-run random 32-byte Bearer token.

import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type Server } from "node:http";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";

import type { FieldstationMcpServer, JsonRpcRequest, JsonRpcResponse } from "./mcp-server.ts";

const MAX_BODY_BYTES = 2 * 1024 * 1024;

export interface McpLoopbackBridge {
  readonly url: string;
  readonly token: string;
  close(): Promise<void>;
}

function bearerMatches(header: string | undefined, expectedToken: string): boolean {
  if (header === undefined || !header.startsWith("Bearer ")) return false;
  const given = Buffer.from(header.slice("Bearer ".length), "utf8");
  const expected = Buffer.from(expectedToken, "utf8");
  return given.length === expected.length && timingSafeEqual(given, expected);
}

/** Starts an ephemeral `127.0.0.1:0` authenticated JSON-RPC bridge to `mcp`. */
export async function startMcpLoopbackBridge(
  mcp: FieldstationMcpServer,
): Promise<McpLoopbackBridge> {
  const token = randomBytes(32).toString("hex");

  const server: Server = createServer((req, res) => {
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

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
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
 * Stdio JSON-RPC proxy (`fst mcp`) forwarding line-delimited MCP messages from
 * an agent subprocess to the live loopback `McpLoopbackBridge`.
 */
export async function runMcpStdioProxy(
  bridgeUrl: string,
  bridgeToken: string,
  input: Readable,
  output: Writable,
  fetchFn: typeof fetch = fetch,
): Promise<void> {
  const parsedUrl = new URL(bridgeUrl);
  if (parsedUrl.hostname !== "127.0.0.1" && parsedUrl.hostname !== "localhost") {
    throw new Error("MCP bridge URL must be on loopback (127.0.0.1)");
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
    const res = await fetchFn(bridgeUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${bridgeToken}`,
      },
      body: JSON.stringify(parsed),
    });
    if (res.status === 204) continue;
    const text = (await res.text()).trim();
    if (text !== "") output.write(`${text}\n`);
  }
}
