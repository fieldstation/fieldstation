// Honest execution guarantees for a local verification run (lifted from legacy guarantees.ts).
//
// Only what is structurally enforced is claimed:
// - An unconfined or `own_agent` run never claims hidden passwords, because an
//   unconfined agent can read what the user's own account can (including keychains).
// - `captures_by_fieldstation` is non-zero only when every kept capture came from
//   the Fieldstation harness itself.

export const CONFINEMENT_KINDS = ['container', 'agent-settings', 'none'] as const;
export type ConfinementKind = (typeof CONFINEMENT_KINDS)[number];

export interface Guarantees {
  /** Agent ran in an isolated container of its own. */
  readonly confined: boolean;
  /** Agent ran on the host machine, restricted by its own settings/MCP fence. */
  readonly fenced: boolean;
  /** Count of Fieldstation-owned captures (0 when none or any non-harness capture was mixed in). */
  readonly captures_by_fieldstation: number;
  /** Number of credentials hidden from a confined or fenced agent (always 0 when unconfined). */
  readonly passwords_hidden_count: number;
  /** User's own external agent ran via MCP (`own-agent`), unconfined by nature. */
  readonly own_agent: boolean;
}

export interface GuaranteesInput {
  readonly confinement: ConfinementKind;
  readonly ownAgent: boolean;
  readonly harnessCaptures: number;
  readonly nonHarnessCaptures?: number;
  readonly hiddenCredentialCount: number;
}

function nonNegativeInt(n: number): number {
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

/** Computes honest run guarantees from structural confinement and harness capture counts. */
export function computeGuarantees(input: GuaranteesInput): Guarantees {
  const confined = input.confinement === 'container' && !input.ownAgent;
  const fenced = input.confinement === 'agent-settings' && !input.ownAgent;
  const nonHarness = nonNegativeInt(input.nonHarnessCaptures ?? 0);
  const capturesByFieldstation = nonHarness === 0 ? nonNegativeInt(input.harnessCaptures) : 0;
  const passwordsHiddenCount = confined || fenced ? nonNegativeInt(input.hiddenCredentialCount) : 0;
  return {
    confined,
    fenced,
    captures_by_fieldstation: capturesByFieldstation,
    passwords_hidden_count: passwordsHiddenCount,
    own_agent: input.ownAgent,
  };
}

/**
 * Concise single-line summary of a run's guarantees, e.g.:
 * "Limited by the agent's own settings · captures by Fieldstation · 1 password hidden from agent".
 */
export function guaranteesLine(g: Guarantees): string {
  const parts: string[] = [
    g.own_agent
      ? 'Your agent, unconfined'
      : g.confined
        ? 'Confined'
        : g.fenced
          ? "Limited by the agent's own settings"
          : 'Unconfined',
  ];
  if (g.captures_by_fieldstation > 0) {
    parts.push('captures by Fieldstation');
  }
  if (g.passwords_hidden_count > 0 && (g.confined || g.fenced)) {
    parts.push(
      g.passwords_hidden_count === 1
        ? '1 password hidden from agent'
        : `${g.passwords_hidden_count} passwords hidden from agent`,
    );
  }
  return parts.join(' · ');
}
