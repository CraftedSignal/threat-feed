import assert from 'node:assert/strict';
import test from 'node:test';
import { briefCardHeadingTag, groupAdjacentBriefs } from './brief-groups.js';

test('grouped card headings are children of the product heading', () => {
  assert.equal(briefCardHeadingTag(true), 'h4');
  assert.equal(briefCardHeadingTag(false), 'h3');
});

const item = (id, vendor, product) => ({ url: `/${id}/`, group_vendor: vendor, group_product: product });

test('groups only adjacent exact vendor and product matches without dropping or reordering links', () => {
  const entries = [item('a', 'Dell', 'Gateway'), item('b', 'Dell', 'Gateway'), item('c', 'Other', 'Gateway'), item('d', 'Dell', 'Gateway'), item('e', '', 'Gateway'), item('f', '', 'Gateway')];
  const runs = groupAdjacentBriefs(entries);
  assert.deepEqual(runs.map(r => r.items.map(i => i.url)), [['/a/', '/b/'], ['/c/'], ['/d/'], ['/e/'], ['/f/']]);
  assert.equal(runs[0].vendor, 'Dell');
  assert.equal(runs[0].product, 'Gateway');
});

test('normalizes outer whitespace but never case folds or combines incomplete identities', () => {
  const runs = groupAdjacentBriefs([item('a', ' Dell ', ' Gateway '), item('b', 'Dell', 'Gateway'), item('c', 'dell', 'Gateway'), item('d', null, 'Gateway'), item('e', null, 'Gateway')]);
  assert.deepEqual(runs.map(r => r.items.length), [2, 1, 1, 1]);
});
