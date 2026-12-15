import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, posix, resolve } from 'node:path';
import ts from 'typescript';

const root = resolve(import.meta.dirname, '..');
const tests = readdirSync(join(root, 'test'), { recursive: true, encoding: 'utf8' })
  .filter(file => /\.(ts|py)$/.test(file)).map(file => `test/${file.replaceAll('\\', '/')}`);
const reached = new Set(['test/suite-complete.ts', ...process.argv.slice(2)]);
for (const path of reached) {
  const source = readFileSync(join(root, path), 'utf8');
  if (path.endsWith('.py')) {
    for (const match of source.matchAll(/^(?:import|from) (\w+)/gm)) {
      const target = `test/${match[1]}.py`;
      if (tests.includes(target)) reached.add(target);
    }
  } else if (path.startsWith('test/')) {
    // Helpers run as subprocesses as well as through static and dynamic imports.
    for (const match of source.matchAll(/['"]([\w./-]+\.ts)['"]/g)) {
      const file = match[1]!;
      const target = file.startsWith('test/') ? file : posix.join(posix.dirname(path), file);
      if (tests.includes(target)) reached.add(target);
    }
  }
}

const orphans = tests.filter(path => path !== 'test/b12.ts' && !reached.has(path)); // B1.2 requires an opt-in hosted checkout.
assert.deepEqual(orphans, [], `test files no job runs: ${orphans.join(', ')}`);

const modifiers = new Set(['skip', 'only', 'todo']);
const isModifier = (name: ts.Node): boolean => {
  if (ts.isComputedPropertyName(name)) name = name.expression;
  return (ts.isIdentifier(name) || ts.isStringLiteralLike(name)) && modifiers.has(name.text);
};
const hasNodeModifier = (node: ts.Node): boolean => {
  if (ts.isPropertyAccessExpression(node) && isModifier(node.name)) return true;
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression) && isModifier(node.argumentExpression)) return true;
  if (ts.isBindingElement(node) && isModifier(node.propertyName ?? node.name)) return true;
  if (ts.isShorthandPropertyAssignment(node) && isModifier(node.name)) return true;
  if (ts.isPropertyAssignment(node) && isModifier(node.name) && node.initializer.kind !== ts.SyntaxKind.FalseKeyword) return true;
  return ts.forEachChild(node, hasNodeModifier) ?? false;
};
const pythonModifier = /@(?:unittest\.)?(?:skip(?:If|Unless)?|expectedFailure)\b|\b(?:skipTest|SkipTest)\s*\(/;
const modified = tests.filter(path => {
  const source = readFileSync(join(root, path), 'utf8');
  return path.endsWith('.py') ? pythonModifier.test(source) : hasNodeModifier(ts.createSourceFile(path, source, ts.ScriptTarget.Latest));
});
assert.deepEqual(modified, [], `skipped or focused tests in: ${modified.join(', ')}`);
console.log('suite-complete: ok');
