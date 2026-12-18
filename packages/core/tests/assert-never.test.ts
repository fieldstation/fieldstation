import assert from 'node:assert/strict';
import { test } from 'node:test';

import { assertNever } from '../src/assert-never.ts';

type Light = 'red' | 'green';

function exhaustive(light: Light): string {
  switch (light) {
    case 'red':
      return 'stop';
    case 'green':
      return 'go';
    default:
      return assertNever(light);
  }
}

function nonExhaustive(light: Light): string {
  switch (light) {
    case 'red':
      return 'stop';
    default:
      // @ts-expect-error: 'green' is unhandled, so `light` is not `never`. tsc fails if this stops erroring.
      return assertNever(light);
  }
}

test('assertNever lets an exhaustive switch over a closed union type-check', () => {
  assert.equal(exhaustive('red'), 'stop');
  assert.equal(exhaustive('green'), 'go');
});

test('assertNever throws at runtime when a value outside the union gets through', () => {
  assert.throws(() => nonExhaustive('green'), { message: 'Unexpected value: "green"' });
});

test('assertNever names values that JSON cannot represent', () => {
  assert.throws(() => assertNever(undefined as never), { message: 'Unexpected value: undefined' });
  assert.throws(() => assertNever(1n as never), { message: 'Unexpected value: 1' });
});
