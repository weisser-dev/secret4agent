import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { setMasked } from '../web/mask.js';

const fake = () => {
  const classes = new Set();
  return { type: 'password', classes, classList: { toggle: (n, on) => (on ? classes.add(n) : classes.delete(n)) } };
};

test('masks with CSS on a text field, so password managers stay quiet', () => {
  const input = fake();
  setMasked(input, true, true);
  assert.equal(input.type, 'text');
  assert.ok(input.classes.has('masked'));
  setMasked(input, false, true);
  assert.ok(!input.classes.has('masked'));
});

test('never shows the value in the clear without CSS masking', () => {
  const input = fake();
  setMasked(input, true, false);
  assert.equal(input.type, 'password');
  setMasked(input, false, false);
  assert.equal(input.type, 'text');
});

test('secret fields opt out of password managers', () => {
  for (const page of ['approve.html', 'view.html']) {
    const field = readFileSync(new URL(`../web/${page}`, import.meta.url), 'utf8').match(/<input id="value"[^>]*>/)[0];
    for (const attr of ['autocomplete="off"', 'data-1p-ignore', 'data-lpignore="true"', 'data-bwignore', 'data-form-type="other"']) {
      assert.ok(field.includes(attr), `${page}: ${attr}`);
    }
  }
});
