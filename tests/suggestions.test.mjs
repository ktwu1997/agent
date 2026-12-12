import { test } from 'node:test';
import assert from 'node:assert/strict';
import { didYouMean } from '../src/cli/suggestions.mjs';

const ADD_KINDS = ['mcp', 'skill', 'model', 'package'];

test('didYouMean: nothing to correct gets no suggestion', () => {
  assert.equal(didYouMean('', ADD_KINDS), null);
  assert.equal(didYouMean('   ', ADD_KINDS), null);
  assert.equal(didYouMean(' ', ['pr', 'strict']), null);
});

test('didYouMean: a typo keeps its suggestion', () => {
  assert.equal(didYouMean('mcpp', ADD_KINDS), 'mcp');
  assert.equal(didYouMean('strcit', ['pr', 'strict']), 'strict');
});
