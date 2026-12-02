import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, copyFile, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';
import test from 'node:test';

// Exercise the real listing and grouping templates with tiny fixture pages,
// avoiding a dependency on the changing production feed corpus.
test('server list groups adjacent matching products while preserving every link and page boundary', async () => {
  const root = await mkdtemp(join(tmpdir(), 'feed-groups-'));
  const site = resolve(import.meta.dirname, '..');
  try {
    for (const dir of ['content/briefs', 'layouts/briefs', 'layouts/partials', 'layouts/_default']) await mkdir(join(root, dir), { recursive: true });
    await writeFile(join(root, 'hugo.toml'), 'baseURL = "https://example.test/"\n[outputs]\nsection = ["HTML", "BriefIndex"]\n[outputFormats.BriefIndex]\nmediaType = "application/json"\nbaseName = "index"\nisPlainText = true\n');
    await writeFile(join(root, 'layouts/_default/baseof.html'), '{{ block "main" . }}{{ end }}');
    for (const name of ['brief-product-identity.html', 'brief-product-group.html']) await copyFile(join(site, 'layouts/partials', name), join(root, 'layouts/partials', name));
    await copyFile(join(site, 'layouts/briefs/list.html'), join(root, 'layouts/briefs/list.html'));
    await copyFile(join(site, 'layouts/briefs/list.briefindex.json'), join(root, 'layouts/briefs/list.briefindex.json'));
    await writeFile(join(root, 'layouts/partials/search.html'), '');
    await writeFile(join(root, 'layouts/partials/briefs-pagination.html'), '');
    await writeFile(join(root, 'layouts/partials/brief-card.html'), '<a data-card href="{{ .RelPermalink }}">{{ .Title }}</a>');
    await writeFile(join(root, 'content/briefs/_index.md'), '---\ntitle: Briefs\n---\n');
    for (let i = 0; i < 32; i++) {
      const minute = String(59 - i).padStart(2, '0');
      const vendor = i === 2 ? 'Other' : 'Dell';
      const product = i === 4 ? '' : 'Gateway';
      const front = { title: `Brief ${i}`, date: `2026-11-30T12:${minute}:00Z`, lastmod: `2026-11-30T12:${minute}:00Z`, vendors: i === 5 ? ['Dell', 'Other'] : [vendor], products: i === 6 ? ['Gateway', 'Other'] : [product] };
      await writeFile(join(root, 'content/briefs', `${String(i).padStart(2, '0')}.md`), `---\n${JSON.stringify(front)}\n---\n`);
    }
    execFileSync('hugo', ['--source', root, '--buildFuture', '--quiet'], { stdio: 'pipe' });
    const page = await readFile(join(root, 'public/briefs/index.html'), 'utf8');
    const page2 = await readFile(join(root, 'public/briefs/page/2/index.html'), 'utf8');
    const index = JSON.parse(await readFile(join(root, 'public/briefs/index.json'), 'utf8'));
    const titles = page.match(/Brief \d+(?=<\/a>)/g);
    assert.deepEqual(titles, Array.from({ length: 30 }, (_, i) => `Brief ${i}`));
    assert.match(page, /<section[^>]*aria-label="Dell · Gateway briefs"/);
    assert.equal((page2.match(/data-card/g) || []).length, 2);
    assert.match(page, /class="text-sm font-semibold text-muted break-words"/);
    const byTitle = (title) => index.items.find(item => item.title === title);
    assert.equal(byTitle('Brief 0').group_vendor, 'Dell');
    assert.equal(byTitle('Brief 0').group_product, 'Gateway');
    for (const i of [4, 5, 6]) assert.equal(byTitle(`Brief ${i}`).group_vendor, undefined);
  } finally { await rm(root, { recursive: true, force: true }); }
});
