export { CLAUDE_CODE_ADAPTER_ID, ClaudeCodeAdapter } from "./claude-code.ts";
export { OWN_AGENT_ADAPTER_ID, OwnAgentAdapter } from "./own-agent.ts";
export {
  ExecutorRegistry,
  createDefaultExecutorRegistry,
  runExecutorAdapter,
  type ProcessLauncher,
} from "./registry.ts";
export type {
  AgentExecutionSpec,
  AgentExecutorAdapter,
  AgentInvocation,
  AgentOutcome,
  RawProcessOutput,
} from "./types.ts";
