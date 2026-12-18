// Risk-tiered review depth and written area risk policies (lifted from legacy risk.ts).
//
// Human attention is a finite budget: `.fieldstation.json` policies describe
// product areas by path globs and plain prose, routing high-risk areas to deep
// verification while letting low-risk changes run quick.

/** Review depth tiers controlling run intensity, comparison, and budget. */
export const REVIEW_DEPTHS = ['quick', 'standard', 'deep', 'break-glass'] as const;
export type ReviewDepth = (typeof REVIEW_DEPTHS)[number];

/** Risk tiers for an area of the product. */
export const RISK_TIERS = ['low', 'standard', 'high'] as const;
export type RiskTier = (typeof RISK_TIERS)[number];

/** One area of an app described in config policies. */
export interface RiskArea {
  readonly name: string;
  readonly risk: RiskTier;
  readonly description: string;
  readonly paths?: readonly string[];
  readonly depth?: ReviewDepth;
  readonly guidance?: string;
}

/** An app's risk policy. */
export interface RiskPolicy {
  readonly areas: readonly RiskArea[];
  readonly default_depth?: ReviewDepth;
  readonly high_risk_depth?: ReviewDepth;
  readonly low_risk_depth?: ReviewDepth;
}

/** What a PR verification run can supply to match against a `RiskPolicy`. */
export interface RiskContext {
  readonly title?: string | null | undefined;
  readonly ticket?: string | null | undefined;
  readonly cover?: string | null | undefined;
  readonly description?: string | null | undefined;
  readonly files?: readonly string[] | undefined;
  /** Explicit depth requested by the operator (e.g. `--depth break-glass`). */
  readonly requested?: ReviewDepth | undefined;
}

/** Resolved review depth, matched areas, and the reason why. */
export interface ReviewDepthPlan {
  readonly depth: ReviewDepth;
  readonly tier: RiskTier;
  readonly matched: readonly RiskArea[];
  readonly reason: string;
  readonly overridden: boolean;
}

/** Concrete run overrides implied by a review depth tier. */
export interface DepthRunOverrides {
  readonly brief?: 'light';
  readonly self_check?: boolean;
  readonly compare?: boolean;
  readonly reproduce?: boolean;
  readonly minutes?: number;
}

const STOP_WORDS = new Set([
  'about', 'after', 'again', 'against', 'almost', 'always', 'another', 'around',
  'because', 'before', 'being', 'between', 'break', 'breaks', 'change', 'changes',
  'check', 'checks', 'could', 'every', 'first', 'from', 'have', 'here', 'into',
  'just', 'like', 'make', 'more', 'most', 'must', 'need', 'needs', 'never',
  'only', 'other', 'over', 'page', 'pages', 'should', 'some', 'such', 'than',
  'that', 'their', 'them', 'then', 'there', 'these', 'they', 'this', 'through',
  'under', 'until', 'user', 'users', 'very', 'what', 'when', 'where', 'which',
  'while', 'with', 'without', 'would', 'your',
]);

/** Whether `value` is a valid `ReviewDepth`. */
export function isReviewDepth(value: unknown): value is ReviewDepth {
  return typeof value === 'string' && (REVIEW_DEPTHS as readonly string[]).includes(value);
}

/** Whether `value` is a valid `RiskTier`. */
export function isRiskTier(value: unknown): value is RiskTier {
  return typeof value === 'string' && (RISK_TIERS as readonly string[]).includes(value);
}

/**
 * Matches a relative repo path against a simple glob (`*`, `**`, `?`).
 * Linear-time memoized segment matching; never supports brace expansion.
 */
export function matchesRiskPath(path: string, pattern: string): boolean {
  const cleanPath = path.replace(/^\/+/, '');
  const cleanPattern = pattern.replace(/^\/+/, '');
  if (cleanPattern === '' || cleanPath === '') return false;
  const pSegs = cleanPath.split('/');
  const gSegs = cleanPattern.split('/');

  const segMatch = (seg: string, glob: string): boolean => {
    let pi = 0;
    let gi = 0;
    let star = -1;
    let match = 0;
    while (pi < seg.length) {
      if (gi < glob.length && (glob[gi] === '?' || glob[gi] === seg[pi])) {
        pi++;
        gi++;
      } else if (gi < glob.length && glob[gi] === '*') {
        star = gi++;
        match = pi;
      } else if (star >= 0) {
        gi = star + 1;
        pi = ++match;
      } else {
        return false;
      }
    }
    while (gi < glob.length && glob[gi] === '*') gi++;
    return gi === glob.length;
  };

  const memo = new Map<number, boolean>();
  const walk = (pi: number, gi: number): boolean => {
    const key = pi * (gSegs.length + 1) + gi;
    const hit = memo.get(key);
    if (hit !== undefined) return hit;
    let ok = false;
    if (gi === gSegs.length) {
      ok = pi === pSegs.length;
    } else if (gSegs[gi] === '**') {
      ok = walk(pi, gi + 1) || (pi < pSegs.length && walk(pi + 1, gi));
    } else if (pi < pSegs.length && segMatch(pSegs[pi]!, gSegs[gi]!)) {
      ok = walk(pi + 1, gi + 1);
    }
    memo.set(key, ok);
    return ok;
  };
  return walk(0, 0);
}

function significantWords(text: string): Set<string> {
  const words = new Set<string>();
  for (const raw of text.toLowerCase().split(/[^a-z0-9]+/)) {
    if (raw.length < 4 || STOP_WORDS.has(raw)) continue;
    words.add(raw);
  }
  return words;
}

function areaMatches(area: RiskArea, context: RiskContext): boolean {
  const files = context.files ?? [];
  if (area.paths !== undefined && area.paths.length > 0 && files.length > 0) {
    if (files.some((f) => area.paths!.some((p) => matchesRiskPath(f, p)))) return true;
  }
  const haystack = [
    context.title ?? '',
    context.ticket ?? '',
    context.cover ?? '',
    context.description ?? '',
  ]
    .join(' ')
    .toLowerCase();
  if (haystack.trim() === '') return false;

  const areaName = area.name.trim().toLowerCase();
  if (areaName.length >= 3 && haystack.includes(areaName)) return true;

  const hayWords = significantWords(haystack);
  if (hayWords.size === 0) return false;
  const nameWords = significantWords(area.name);
  for (const w of nameWords) {
    if (hayWords.has(w)) return true;
  }
  const descWords = significantWords(area.description);
  let hits = 0;
  for (const w of descWords) {
    if (hayWords.has(w)) {
      hits++;
      if (hits >= 2) return true;
    }
  }
  return false;
}

const DEPTH_RANK: Readonly<Record<ReviewDepth, number>> = {
  'break-glass': 0,
  quick: 1,
  standard: 2,
  deep: 3,
};

const TIER_RANK: Readonly<Record<RiskTier, number>> = {
  low: 0,
  standard: 1,
  high: 2,
};

/**
 * Resolves the review depth for a PR from a `RiskPolicy` and PR context.
 * High-risk areas always win over lower-risk areas unless explicitly overridden.
 */
export function resolveReviewDepth(
  policy: RiskPolicy | null | undefined,
  context: RiskContext = {},
): ReviewDepthPlan {
  const matched =
    policy == null ? [] : policy.areas.filter((area) => areaMatches(area, context));

  let tier: RiskTier = 'standard';
  if (matched.length > 0) {
    tier = matched.reduce<RiskTier>(
      (highest, area) => (TIER_RANK[area.risk] > TIER_RANK[highest] ? area.risk : highest),
      'low',
    );
  }

  const names = matched.map((a) => a.name).join(', ');
  if (context.requested !== undefined) {
    const reason =
      context.requested === 'break-glass'
        ? matched.length > 0
          ? `Break-glass override (matched ${names})`
          : 'Break-glass override'
        : matched.length > 0
          ? `${context.requested} depth requested (matched ${names})`
          : `${context.requested} depth requested`;
    return {
      depth: context.requested,
      tier,
      matched,
      reason,
      overridden: true,
    };
  }

  if (matched.length === 0) {
    const depth = policy?.default_depth ?? 'standard';
    return {
      depth,
      tier: 'standard',
      matched: [],
      reason:
        policy?.default_depth !== undefined
          ? `App default depth (${depth})`
          : 'Standard review depth',
      overridden: false,
    };
  }

  const defaultForTier = (t: RiskTier): ReviewDepth =>
    t === 'high'
      ? (policy?.high_risk_depth ?? 'deep')
      : t === 'low'
        ? (policy?.low_risk_depth ?? 'quick')
        : (policy?.default_depth ?? 'standard');

  const topAreas = matched.filter((a) => a.risk === tier);
  let depth = defaultForTier(tier);
  for (const area of topAreas) {
    if (area.depth !== undefined && DEPTH_RANK[area.depth] > DEPTH_RANK[depth]) {
      depth = area.depth;
    } else if (area.depth !== undefined && topAreas.length === 1) {
      depth = area.depth;
    }
  }

  return {
    depth,
    tier,
    matched,
    reason: `Matched ${tier}-risk ${matched.length === 1 ? 'area' : 'areas'}: ${names}`,
    overridden: false,
  };
}

/** Concrete run overrides for a chosen review depth. */
export function depthRunOverrides(depth: ReviewDepth): DepthRunOverrides {
  switch (depth) {
    case 'quick':
      return { brief: 'light', self_check: false, compare: false, reproduce: false, minutes: 10 };
    case 'break-glass':
      return { brief: 'light', self_check: false, compare: false, reproduce: false, minutes: 8 };
    case 'deep':
      return { self_check: true, compare: true, reproduce: true };
    case 'standard':
      return {};
  }
}

/** Human-readable label for a review depth. */
export const REVIEW_DEPTH_WORDS: Readonly<Record<ReviewDepth, string>> = {
  quick: 'Quick',
  standard: 'Standard',
  deep: 'Deep',
  'break-glass': 'Break-glass',
};

/** One-line summary of a `RiskPolicy`. */
export function riskPolicyWords(policy: RiskPolicy): string {
  const high = policy.areas.filter((a) => a.risk === 'high').length;
  const standard = policy.areas.filter((a) => a.risk === 'standard').length;
  const low = policy.areas.filter((a) => a.risk === 'low').length;
  const tiers = [
    high > 0 ? `${high} high` : null,
    standard > 0 ? `${standard} standard` : null,
    low > 0 ? `${low} low` : null,
  ].filter((x): x is string => x !== null);
  const areasPart =
    policy.areas.length === 0
      ? 'no areas'
      : `${policy.areas.length} ${policy.areas.length === 1 ? 'area' : 'areas'}${tiers.length > 0 ? ` (${tiers.join(', ')})` : ''}`;
  const defaultPart =
    policy.default_depth === undefined ? null : `default ${policy.default_depth}`;
  return [areasPart, defaultPart].filter((x): x is string => x !== null).join(' · ');
}

/** Formats matched risk descriptions into concise run guidance for any agent executor. */
export function riskGuidancePrompt(plan: ReviewDepthPlan): string | null {
  if (plan.matched.length === 0 && plan.depth === 'standard') return null;
  const lines: string[] = [`Review depth: ${plan.depth} (${plan.reason}).`];
  if (plan.depth === 'break-glass') {
    lines.push(
      'Incident/hotfix fast-path: verify the targeted regression fix and its direct side effects first; skip unrelated exploratory sweeps.',
    );
  } else if (plan.depth === 'quick') {
    lines.push(
      "Low-risk fast-path: verify the ticket's acceptance criteria cleanly and stop once confirmed; flag only clear user-facing defects.",
    );
  } else if (plan.depth === 'deep') {
    lines.push(
      'High-risk area touched: test thoroughly across edge cases, permissions/state transitions, and baseline comparison where available.',
    );
  }
  if (plan.matched.length > 0) {
    lines.push('Touched risk areas:');
    for (const area of plan.matched) {
      lines.push(
        `- ${area.name} [${area.risk} risk]: ${area.description}${area.guidance ? ` Guidance: ${area.guidance}` : ''}`,
      );
    }
  }
  return lines.join('\n');
}
