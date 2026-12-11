import assert from 'node:assert/strict';
import test from 'node:test';

class Element {
  constructor(tagName) { this.tagName = tagName; this.children = []; this.dataset = {}; }
  append(...children) { this.children.push(...children); }
}

globalThis.document = { addEventListener() {}, createElement: (tag) => new Element(tag) };
const { createClientCard } = await import('./app.js');

function find(node, tag) {
  return node.tagName === tag ? node : node.children.map(child => find(child, tag)).find(Boolean);
}

test('filtered card keeps its link and uses the correct heading for its group', () => {
  const item = { url: '/briefs/example/', title: 'Example CVE', severity: 'high', type: 'advisory', activity_at: '2026-11-30T12:00:00Z' };
  const grouped = createClientCard(item, true);
  assert.equal(grouped.href, item.url);
  assert.equal(find(grouped, 'h4').textContent, item.title);
  assert.equal(find(grouped, 'h3'), undefined);
  const standalone = createClientCard(item);
  assert.equal(find(standalone, 'h3').textContent, item.title);
  assert.equal(find(standalone, 'h4'), undefined);
});
