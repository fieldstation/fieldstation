/**
 * Marks the unreachable branch of an exhaustive `switch` over a closed union.
 * If a case is missing, the call fails to type-check. If an unvalidated value
 * reaches it at runtime, it throws instead of falling through to a default.
 */
export function assertNever(value: never): never {
  throw new Error(`Unexpected value: ${describe(value)}`);
}

function describe(value: unknown): string {
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return String(value);
  }
}
