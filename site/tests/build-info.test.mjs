import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, copyFile, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';
import test from 'node:test';

test('shared build identity changes without changing the no-JavaScript page', async () => {
  const root = await mkdtemp(join(tmpdir(), 'feed-build-info-'));
  const site = resolve(import.meta.dirname, '..');
  try {
    await mkdir(join(root, 'layouts/partials'), { recursive: true });
    await writeFile(join(root, 'hugo.toml'), `baseURL = "https://example.test/"\ntitle = "Feed"\n[outputs]\nhome = ["HTML", "BuildInfoJSON", "BuildInfoHTML"]\n[outputFormats.BuildInfoJSON]\nmediaType = "application/json"\nbaseName = "build-info"\nisPlainText = true\nnotAlternative = true\n[outputFormats.BuildInfoHTML]\nmediaType = "text/html"\nbaseName = "build-info"\nnotAlternative = true\n[security.funcs]\ngetenv = ['^HUGO_', '^CI$', '^GITHUB_SHA$']\n`);
    await copyFile(join(site, 'layouts/partials/footer.html'), join(root, 'layouts/partials/footer.html'));
    await copyFile(join(site, 'layouts/index.buildinfojson.json'), join(root, 'layouts/index.buildinfojson.json'));
    await copyFile(join(site, 'layouts/index.buildinfohtml.html'), join(root, 'layouts/index.buildinfohtml.html'));
    await writeFile(join(root, 'layouts/index.html'), '{{ partial "footer.html" . }}');
    const versions = ['a'.repeat(40), 'b'.repeat(40)];
    for (let i=0; i<versions.length; i++) execFileSync('hugo', ['--source', root, '--destination', join(root, `out${i}`), '--clock', `2026-12-02T16:0${i}:00Z`, '--quiet'], { env: { ...process.env, GITHUB_SHA: versions[i] }, stdio: 'pipe' });
    const [pageA,pageB] = await Promise.all([0,1].map(i => readFile(join(root,`out${i}/index.html`),'utf8')));
    assert.equal(pageA,pageB, 'build identity must not change ordinary HTML');
    assert.match(pageA, /href="\/build-info\.html"[^>]*>Deployment details<\/a>/);
    const [a,b] = await Promise.all([0,1].map(async i => JSON.parse(await readFile(join(root,`out${i}/build-info.json`),'utf8'))));
    assert.equal(a.version,'aaaaaaa'); assert.equal(b.version,'bbbbbbb');
    for (let i=0; i<2; i++) {
      const fallback=await readFile(join(root,`out${i}/build-info.html`),'utf8');
      assert.match(fallback, new RegExp(`Version ${versions[i].slice(0,7)}`));
      assert.match(fallback, new RegExp(`2026-12-02 16:0${i} UTC`));
    }
  } finally { await rm(root,{recursive:true,force:true}); }
});
