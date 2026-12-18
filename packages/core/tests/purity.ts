import { dirname, isAbsolute, relative, resolve } from 'node:path';

import ts from 'typescript';

export type PurityRule =
  | 'non-relative-import'
  | 'import-outside-core'
  | 'non-literal-import'
  | 'require'
  | 'clock'
  | 'randomness'
  | 'dynamic-code'
  | 'locale'
  | 'forbidden-global'
  | 'reference-directive'
  | 'ambient-declaration'
  | 'type-check-suppressed';

export type PurityViolation = {
  file: string;
  line: number;
  column: number;
  rule: PurityRule;
  text: string;
};

// Globals flagged wherever they are read, so an alias (`const C = Date`) is caught
// where it is taken. Some also fail to type-check under core's ES-only lib; this
// list catches them even if that tsconfig is loosened.
const forbiddenGlobals = new Map<string, PurityRule>([
  // Date reads the clock and the host time zone. Time is passed in as data.
  ['Date', 'clock'],
  ['eval', 'dynamic-code'],
  ['Function', 'dynamic-code'],
  ['Intl', 'locale'],
  ['crypto', 'forbidden-global'],
  ['performance', 'forbidden-global'],
  ['setTimeout', 'forbidden-global'],
  ['setInterval', 'forbidden-global'],
  ['clearTimeout', 'forbidden-global'],
  ['clearInterval', 'forbidden-global'],
  ['setImmediate', 'forbidden-global'],
  ['clearImmediate', 'forbidden-global'],
  ['queueMicrotask', 'forbidden-global'],
  ['globalThis', 'forbidden-global'],
  // Node's environment, network, and module loader.
  ['global', 'forbidden-global'],
  ['process', 'forbidden-global'],
  ['fetch', 'forbidden-global'],
  ['Buffer', 'forbidden-global'],
  ['require', 'require'],
  // Garbage collection timing is nondeterministic.
  ['WeakRef', 'forbidden-global'],
  ['FinalizationRegistry', 'forbidden-global'],
]);

// Comments that change what tsc checks. A triple-slash `reference` directive
// (`types`, `lib`, `path`, `no-default-lib`) can load Node's or the DOM's types
// despite core's `"types": []`; a suppression comment hides a type error. Matched
// in the raw text, so the same words inside a string are flagged too.
const commentRules: [pattern: RegExp, rule: PurityRule][] = [
  [/^[ \t]*\/\/\/[ \t]*<reference\b/gm, 'reference-directive'],
  [/@ts-(?:ignore|nocheck|expect-error)\b/gi, 'type-check-suppressed'],
];

// Members flagged on any object, since syntax can't tell what the object is.
// `constructor` reaches the Function constructor from any function value; the
// locale methods depend on the host's ICU data and default locale.
const forbiddenMembers = new Map<string, PurityRule>([
  ['constructor', 'dynamic-code'],
  ['localeCompare', 'locale'],
  ['toLocaleString', 'locale'],
  ['toLocaleDateString', 'locale'],
  ['toLocaleTimeString', 'locale'],
  ['toLocaleUpperCase', 'locale'],
  ['toLocaleLowerCase', 'locale'],
]);

/**
 * Finds the constructs ADR 0002 forbids in core/src. Syntactic only, so it is
 * deliberately strict: a forbidden name is flagged wherever it is read, even if
 * a local binding shadows it. It checks this list, not purity in general: a
 * computed key on an arbitrary object (`f[key]`) can still escape it, an
 * error's `stack` (host file paths) isn't flagged, and a Node global that isn't
 * listed is left to tsc under the ES-only lib.
 */
export function findPurityViolations(fileName: string, sourceText: string, coreRoot: string): PurityViolation[] {
  const sourceFile = ts.createSourceFile(fileName, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const violations: PurityViolation[] = [];

  function report(node: ts.Node, rule: PurityRule): void {
    const { line, character } = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
    violations.push({ file: fileName, line: line + 1, column: character + 1, rule, text: node.getText(sourceFile) });
  }

  for (const [pattern, rule] of commentRules) {
    for (const match of sourceText.matchAll(pattern)) {
      const { line, character } = sourceFile.getLineAndCharacterOfPosition(match.index);
      violations.push({ file: fileName, line: line + 1, column: character + 1, rule, text: match[0] });
    }
  }

  function checkSpecifier(node: ts.Node, specifier: string): void {
    if (!specifier.startsWith('./') && !specifier.startsWith('../')) {
      report(node, 'non-relative-import');
      return;
    }
    const target = relative(coreRoot, resolve(dirname(fileName), specifier));
    if (isAbsolute(target) || target.split(/[\\/]/)[0] === '..') {
      report(node, 'import-outside-core');
    }
  }

  function visit(node: ts.Node): void {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      checkSpecifier(node, node.moduleSpecifier.text);
    } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      report(node, 'require');
    } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument) && ts.isStringLiteral(node.argument.literal)) {
      checkSpecifier(node, node.argument.literal.text);
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const [argument] = node.arguments;
      if (argument && ts.isStringLiteralLike(argument)) {
        checkSpecifier(node, argument.text);
      } else {
        report(node, 'non-literal-import');
      }
    } else if (ts.isMetaProperty(node) && node.keywordToken === ts.SyntaxKind.ImportKeyword) {
      // `import.meta` exposes the module's host file path and resolver.
      report(node, 'forbidden-global');
    } else if (isAmbient(node)) {
      // `declare const process: …` or `declare global` makes tsc accept a global the
      // ES-only lib doesn't define.
      report(node, 'ambient-declaration');
    } else {
      const rule = environmentRule(node);
      if (rule !== undefined) report(node, rule);
    }
    ts.forEachChild(node, visit);
  }

  visit(sourceFile);
  return violations;
}

// The rule broken by a name that reaches the clock, randomness, locale, or the environment.
function environmentRule(node: ts.Node): PurityRule | undefined {
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) {
    return forbiddenMembers.get(node.argumentExpression.text);
  }
  if (!ts.isIdentifier(node)) return undefined;
  const member = forbiddenMembers.get(node.text);
  if (member !== undefined) return member;
  if (isPropertyName(node)) return undefined;
  // `declare global` is flagged as an ambient declaration; its name isn't a read.
  if (ts.isModuleDeclaration(node.parent) && node.parent.name === node) return undefined;
  if (node.text === 'Math') return isDeterministicMathMember(node) ? undefined : 'randomness';
  return forbiddenGlobals.get(node.text);
}

function isAmbient(node: ts.Node): boolean {
  return ts.canHaveModifiers(node) && (ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.DeclareKeyword) ?? false);
}

// `Math` is allowed only as `Math.max` or `Math['max']`: a literal member other
// than `random`. Any other use (an alias, destructuring, a computed key, passing
// Math itself) could reach `random`, so it is flagged.
function isDeterministicMathMember(node: ts.Identifier): boolean {
  const parent = node.parent;
  if (ts.isPropertyAccessExpression(parent) && parent.expression === node) {
    return parent.name.text !== 'random';
  }
  if (ts.isElementAccessExpression(parent) && parent.expression === node && ts.isStringLiteralLike(parent.argumentExpression)) {
    return parent.argumentExpression.text !== 'random';
  }
  return false;
}

// True when the identifier names a property or member rather than reading a binding.
function isPropertyName(node: ts.Identifier): boolean {
  const parent = node.parent;
  if (ts.isPropertyAccessExpression(parent) || ts.isQualifiedName(parent)) {
    return (ts.isPropertyAccessExpression(parent) ? parent.name : parent.right) === node;
  }
  if (ts.isBindingElement(parent)) {
    return parent.propertyName === node;
  }
  return (
    (ts.isPropertyAssignment(parent) ||
      ts.isPropertyDeclaration(parent) ||
      ts.isPropertySignature(parent) ||
      ts.isMethodDeclaration(parent) ||
      ts.isMethodSignature(parent) ||
      ts.isGetAccessorDeclaration(parent) ||
      ts.isSetAccessorDeclaration(parent)) &&
    parent.name === node
  );
}
