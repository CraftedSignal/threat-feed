import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { renderBuildInfo } from './build-info.js';

test('loads deployment details without reusing the browser HTTP cache', async () => {
  const link = { textContent: 'Deployment details' };
  let requested;
  await renderBuildInfo(link, async (url, options) => {
    requested = { url, options };
    return { ok: true, json: async () => ({ version: 'a1b2c3d', built_at: '2026-12-02 16:00 UTC' }) };
  });
  assert.equal(requested.url, '/build-info.json');
  assert.equal(requested.options.cache, 'no-store');
  assert.equal(link.textContent, 'Deployment details: Version a1b2c3d · 2026-12-02 16:00 UTC');
});

test('keeps the accessible fallback on failure or invalid data', async () => {
  for (const fetcher of [async () => { throw new Error('offline'); }, async () => ({ ok: false }), async () => ({ ok: true, json: async () => ({ version: '<img>', built_at: '' }) })]) {
    const link = { textContent: 'Deployment details' };
    await renderBuildInfo(link, fetcher);
    assert.equal(link.textContent, 'Deployment details');
  }
});
