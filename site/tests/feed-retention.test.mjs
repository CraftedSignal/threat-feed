import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';

test('taxonomy syndication uses bounded excerpts while canonical feeds retain the full article', () => {
  const root = mkdtempSync(join(tmpdir(), 'feed-excerpts-'));
  const content = join(root, 'content');
  mkdirSync(join(content, 'briefs'), { recursive: true });
  writeFileSync(join(content, 'briefs', '_index.md'), '---\ntitle: Briefs\n---\n');
  writeFileSync(join(content, 'briefs', 'fixture.md'), '---\ntitle: Fixture\ndate: 2026-10-01\ndescription: Brief excerpt.\ntags: [fixture]\nproducts: [Fixture product]\n---\nFULL_ARTICLE_SENTINEL\n');
  const output = join(root, 'public');
  try {
    const result = spawnSync('hugo', ['--quiet', '--contentDir', content, '--destination', output], { cwd: resolve('.'), encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    for (const path of ['feed.json', 'briefs/feed.json']) {
      assert.match(JSON.parse(readFileSync(join(output, path), 'utf8')).items[0].content_html, /FULL_ARTICLE_SENTINEL/);
    }
    assert.match(readFileSync(join(output, 'feed.xml'), 'utf8'), /FULL_ARTICLE_SENTINEL/);
    for (const path of ['tags/fixture', 'products/fixture-product']) {
      const feed = JSON.parse(readFileSync(join(output, path, 'feed.json'), 'utf8'));
      assert.match(feed.items[0].content_html, /Brief excerpt/);
      assert.doesNotMatch(feed.items[0].content_html, /FULL_ARTICLE_SENTINEL/);
      assert.match(feed.items[0].url, /\/briefs\/fixture\/$/);
      const rss = readFileSync(join(output, path, 'feed.xml'), 'utf8');
      assert.match(rss, /Brief excerpt/);
      assert.doesNotMatch(rss, /FULL_ARTICLE_SENTINEL/);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
