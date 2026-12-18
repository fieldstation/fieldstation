import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { canonicalize } from '../src/ledger/jcs.ts';

// JSON Canonicalization Scheme, RFC 8785 (ADR 0003, Tamper evidence). The vectors
// are copied from the RFC text (https://www.rfc-editor.org/rfc/rfc8785.txt): the
// sample in 3.2.2 and 3.2.3, the sorting data in 3.2.3, the UTF-8 bytes in 3.2.4,
// and Table 1 in Appendix B. Ledger hashes depend on this being exact.

describe('RFC 8785 vectors', () => {
  test('3.2.3: the 3.2.2 sample, canonicalized', () => {
    // The 3.2.2 input, as parsed JSON.
    const parsed = JSON.parse(
      '{"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],' +
        ' "string": "\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/", "literals": [null, true, false]}',
    ) as unknown;
    assert.equal(
      canonicalize(parsed),
      '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}',
    );
  });

  test('3.2.4: the canonical sample as UTF-8 bytes', () => {
    const parsed = JSON.parse(
      '{"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],' +
        ' "string": "\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/", "literals": [null, true, false]}',
    ) as unknown;
    const hex = [...new TextEncoder().encode(canonicalize(parsed))].map((b) => b.toString(16).padStart(2, '0')).join(' ');
    assert.equal(
      hex,
      [
        '7b 22 6c 69 74 65 72 61 6c 73 22 3a 5b 6e 75 6c 6c 2c 74 72',
        '75 65 2c 66 61 6c 73 65 5d 2c 22 6e 75 6d 62 65 72 73 22 3a',
        '5b 33 33 33 33 33 33 33 33 33 2e 33 33 33 33 33 33 33 2c 31',
        '65 2b 33 30 2c 34 2e 35 2c 30 2e 30 30 32 2c 31 65 2d 32 37',
        '5d 2c 22 73 74 72 69 6e 67 22 3a 22 e2 82 ac 24 5c 75 30 30',
        '30 66 5c 6e 41 27 42 5c 22 5c 5c 5c 5c 5c 22 2f 22 7d',
      ].join(' '),
    );
  });

  test('3.2.3: properties sort by UTF-16 code units', () => {
    const parsed = JSON.parse(
      '{"\\u20ac": "Euro Sign", "\\r": "Carriage Return", "\\ufb33": "Hebrew Letter Dalet With Dagesh", "1": "One",' +
        ' "\\ud83d\\ude00": "Emoji: Grinning Face", "\\u0080": "Control", "\\u00f6": "Latin Small Letter O With Diaeresis"}',
    ) as Record<string, string>;
    // Parsing the output back would reorder the integer-like key "1", so read the order from the text.
    const text = canonicalize(parsed);
    const positions = Object.values(parsed).map((v) => [v, text.indexOf(`"${v}"`)] as const).sort((a, b) => a[1] - b[1]).map(([v]) => v);
    assert.deepEqual(positions, [
      'Carriage Return',
      'One',
      'Control',
      'Latin Small Letter O With Diaeresis',
      'Euro Sign',
      'Emoji: Grinning Face',
      'Hebrew Letter Dalet With Dagesh',
    ]);
  });

  // Appendix B, Table 1: IEEE 754 bits (hex) and the JSON representation.
  const table: [string, string | null][] = [
    ['0000000000000000', '0'],
    ['8000000000000000', '0'],
    ['0000000000000001', '5e-324'],
    ['8000000000000001', '-5e-324'],
    ['7fefffffffffffff', '1.7976931348623157e+308'],
    ['ffefffffffffffff', '-1.7976931348623157e+308'],
    ['4340000000000000', '9007199254740992'],
    ['c340000000000000', '-9007199254740992'],
    ['4430000000000000', '295147905179352830000'],
    ['7fffffffffffffff', null],
    ['7ff0000000000000', null],
    ['44b52d02c7e14af5', '9.999999999999997e+22'],
    ['44b52d02c7e14af6', '1e+23'],
    ['44b52d02c7e14af7', '1.0000000000000001e+23'],
    ['444b1ae4d6e2ef4e', '999999999999999700000'],
    ['444b1ae4d6e2ef4f', '999999999999999900000'],
    ['444b1ae4d6e2ef50', '1e+21'],
    ['3eb0c6f7a0b5ed8c', '9.999999999999997e-7'],
    ['3eb0c6f7a0b5ed8d', '0.000001'],
    ['41b3de4355555553', '333333333.3333332'],
    ['41b3de4355555554', '333333333.33333325'],
    ['41b3de4355555555', '333333333.3333333'],
    ['41b3de4355555556', '333333333.3333334'],
    ['41b3de4355555557', '333333333.33333343'],
    ['becbf647612f3696', '-0.0000033333333333333333'],
    ['43143ff3c1cb0959', '1424953923781206.2'],
  ];
  for (const [bits, json] of table) {
    test(`Appendix B: ${bits} is ${json ?? 'an error'}`, () => {
      const view = new DataView(new ArrayBuffer(8));
      view.setBigUint64(0, BigInt(`0x${bits}`));
      const n = view.getFloat64(0);
      if (json === null) assert.throws(() => canonicalize(n), /not permitted/);
      else assert.equal(canonicalize(n), json);
    });
  }
});

describe('canonical form properties', () => {
  test('key order in the input does not change the output', () => {
    assert.equal(canonicalize({ b: 1, a: { d: [3, { y: 1, x: 2 }], c: null } }), canonicalize({ a: { c: null, d: [3, { x: 2, y: 1 }] }, b: 1 }));
    assert.equal(canonicalize({ b: 1, a: 2 }), '{"a":2,"b":1}');
  });

  test('array order is kept', () => {
    assert.equal(canonicalize([3, 1, 2]), '[3,1,2]');
  });

  test('canonicalizing parsed canonical output gives the same text', () => {
    const value = { z: 'é\u0001\n"\\', a: [1.5, -0, true, false, null, {}, []], m: { '': 0, aa: 1, a: 2, ab: 3 } };
    const once = canonicalize(value);
    assert.equal(canonicalize(JSON.parse(once) as unknown), once);
    assert.equal(once, '{"a":[1.5,0,true,false,null,{},[]],"m":{"":0,"a":2,"aa":1,"ab":3},"z":"é\\u0001\\n\\"\\\\"}');
  });
});

describe('canonicalize refuses what JSON or RFC 8785 does not permit', () => {
  const refusals: [string, unknown, RegExp][] = [
    ['NaN', Number.NaN, /not permitted/],
    ['Infinity', Number.NEGATIVE_INFINITY, /not permitted/],
    ['a lone high surrogate', 'a\ud800b', /lone surrogate/],
    ['a lone low surrogate in a key', { '\udead': 1 }, /lone surrogate/],
    ['undefined', undefined, /not JSON/],
    ['an undefined property', { a: undefined }, /not JSON/],
    ['a hole in an array', [1, , 3], /not JSON/],
    ['a function', () => 1, /not JSON/],
    ['a bigint', 1n, /not JSON/],
    ['a symbol', Symbol('s'), /not JSON/],
    ['a class instance', new (class Thing {})(), /plain object/],
    ['a Map', new Map(), /plain object/],
  ];
  for (const [name, value, error] of refusals) {
    test(name, () => assert.throws(() => canonicalize(value), error));
  }

  test('a surrogate pair is kept as is', () => {
    assert.equal(canonicalize('😀'), '"😀"');
  });
});
