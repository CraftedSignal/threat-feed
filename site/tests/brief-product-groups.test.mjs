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
    await copyFile(join(site, 'layouts/_default/term.html'), join(root, 'layouts/_default/term.html'));
    await writeFile(join(root, 'layouts/partials/search.html'), '');
    await writeFile(join(root, 'layouts/partials/briefs-pagination.html'), '');
    for (const name of ['brief-card.html', 'relative-time.html']) await copyFile(join(site, 'layouts/partials', name), join(root, 'layouts/partials', name));
    await writeFile(join(root, 'content/briefs/_index.md'), '---\ntitle: Briefs\n---\n');
    for (let i = 0; i < 32; i++) {
      const minute = String(59 - i).padStart(2, '0');
      const vendor = i === 2 ? 'Other' : 'Dell';
      const product = i === 4 ? '' : 'Gateway';
      const front = { title: `Brief ${i}`, date: `2026-11-30T12:${minute}:00Z`, lastmod: `2026-11-30T12:${minute}:00Z`, tags: ['fixture'], vendors: i === 5 ? ['Dell', 'Other'] : [vendor], products: i === 6 ? ['Gateway', 'Other'] : [product] };
      const versionA = 'DiskStation Manager (< 7.3.2-86009-5, < 7.4.1-90080-1)';
      const versionB = 'DiskStation Manager (< 7.3.2-86009-5)';
      if (i >= 7 && i <= 11) {
        front.vendors = ['Synology'];
        front.products = i === 7 ? [versionA] : i === 8 ? [versionB] : i === 9 ? ['DiskStation Manager (Enterprise < 7.4)'] : i === 10 ? [versionA, versionB] : [versionB, versionA];
      }
      if (i >= 12 && i <= 15) {
        front.vendors = ['Synology'];
        front.products = [['DiskStation Manager (64-bit)'], ['DiskStation Manager (Cloud)'], ['DiskStation Manager (DSM, < 7.3.2-86009-5)'], ['DiskStation Manager (32 > 16)']][i - 12];
      }
      await writeFile(join(root, 'content/briefs', `${String(i).padStart(2, '0')}.md`), `---\n${JSON.stringify(front)}\n---\n`);
    }
    execFileSync('hugo', ['--source', root, '--buildFuture', '--quiet'], { stdio: 'pipe' });
    const page = await readFile(join(root, 'public/briefs/index.html'), 'utf8');
    const page2 = await readFile(join(root, 'public/briefs/page/2/index.html'), 'utf8');
    const tagPage = await readFile(join(root, 'public/tags/fixture/index.html'), 'utf8');
    const index = JSON.parse(await readFile(join(root, 'public/briefs/index.json'), 'utf8'));
    const titles = page.match(/Brief \d+(?=<\/h[34]>)/g);
    assert.deepEqual(titles, Array.from({ length: 30 }, (_, i) => `Brief ${i}`));
    assert.match(page, /<section[^>]*aria-label="Dell · Gateway briefs"/);
    assert.equal((page2.match(/class="brief-card /g) || []).length, 2);
    assert.match(page, /class="text-sm font-semibold text-muted break-words"/);
    assert.match(page, /<h4[^>]*>Brief 0<\/h4>/);
    // The same brief is grouped in the listing but standalone in a taxonomy.
    // A render cache must preserve the correct heading at both call sites.
    assert.match(tagPage, /<h3[^>]*>Brief 0<\/h3>/);
    assert.doesNotMatch(tagPage, /<h4[^>]*>Brief 0<\/h4>/);
    assert.match(page, /<h4[^>]*>Brief 1<\/h4>/);
    assert.match(page, /<h3[^>]*>Brief 2<\/h3>/);
    assert.match(page, /<h3[^>]*>Brief 3<\/h3>/);
    const byTitle = (title) => index.items.find(item => item.title === title);
    assert.equal(byTitle('Brief 0').group_vendor, 'Dell');
    assert.equal(byTitle('Brief 0').group_product, 'Gateway');
    for (const i of [4, 5, 6]) assert.equal(byTitle(`Brief ${i}`).group_vendor, undefined);
    for (const i of [7, 8, 10, 11]) assert.equal(byTitle(`Brief ${i}`).group_product, 'DiskStation Manager');
    assert.equal(byTitle('Brief 9').group_product, 'DiskStation Manager (Enterprise < 7.4)');
    for (const i of [12, 13, 14, 15]) assert.notEqual(byTitle(`Brief ${i}`).group_product, 'DiskStation Manager');
    assert.match(page, /aria-label="Synology · DiskStation Manager briefs"/);
  } finally { await rm(root, { recursive: true, force: true }); }
});
