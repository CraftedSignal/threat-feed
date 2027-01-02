"""Static-site workflow contracts migrated from internal/workflowconfig Go tests.

Tests read the actual repository workflow files; no tooling-repository fixtures.
"""
from pathlib import Path
from fnmatch import fnmatchcase
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def workflow(name):
    return yaml.safe_load((ROOT / '.github' / 'workflows' / name).read_text())


def triggers(value):
    # PyYAML's YAML 1.1 resolver treats the Actions key `on` as boolean true.
    return value.get('on', value.get(True, {}))


def steps(job):
    return job['steps']


def action(job, name):
    return next(s for s in steps(job) if name in s.get('uses', ''))


def artifact_upload(job, artifact):
    return next(s for s in steps(job) if 'actions/upload-artifact' in s.get('uses', '')
                and s['with']['name'] == artifact)


class SiteWorkflowContracts(unittest.TestCase):
    def setUp(self):
        self.site = workflow('site.yml')
        self.jobs = self.site['jobs']

    def test_batches_production_and_keeps_manual_pr_gates(self):
        event = triggers(self.site)
        self.assertEqual(event['push']['branches'], ['main'])
        paths = event['push']['paths']
        # GitHub evaluates ordered negative patterns and allows a later
        # positive pattern to re-include a path.
        def starts_deploy(path):
            matched = False
            for pattern in paths:
                negative = pattern.startswith('!')
                if fnmatchcase(path, pattern[1:] if negative else pattern):
                    matched = not negative
            return matched

        for path in ['site/layouts/briefs/list.html', 'site/assets/js/app.js',
                     'site/data/actor_aliases.yml', 'site/hugo.toml',
                     'site/content/about.md', 'site/content/briefs/_index.md',
                     'site/static/fonts/inter.woff2', 'site/static/favicon.svg',
                     'site/package-lock.json', 'site/Makefile', 'site/tools/hugo/Dockerfile',
                     'site/tools/cloud-run/main.go', 'site/tools/cloud-run/wait-ready.py',
                     '.github/scripts/materialize-stix.py', '.github/scripts/materialize-feed.py',
                     'site/scripts/stage-current-stix-releases.mjs',
                     '.github/workflows/site.yml', '.github/scripts/install-hugo.sh',
                     '.github/scripts/install-feedcheck.py', '.github/scripts/check_taxonomy_links.py',
                     '.github/scripts/validate-and-index.sh',
                     '.github/tooling/feedcheck.json', 'site/static/stix.json']:
            with self.subTest(path=path):
                self.assertTrue(starts_deploy(path))
        for path in ['site/content/briefs/new-brief.md',
                     'site/static/stix/2026-12.json',
                     'site/static/stix/releases/hash.json',
                     'site/static/briefs/old-brief/index.html', 'README.md']:
            with self.subTest(path=path):
                self.assertFalse(starts_deploy(path))
        self.assertEqual(event['schedule'], [{'cron': '7,22,37,52 * * * *'}])
        self.assertIn('workflow_dispatch', event)
        self.assertEqual(self.site['concurrency']['cancel-in-progress'], "${{ github.event_name == 'pull_request' }}")
        group = self.site['concurrency']['group']
        for term in ['pull_request', 'production']:
            self.assertIn(term, group)
        # A required check cannot live behind a workflow path filter: GitHub
        # otherwise leaves documentation-only PRs waiting for an absent check.
        self.assertNotIn('paths', event['pull_request'])
        self.assertIn('pull_request', self.jobs['validate']['if'])
        for name in ['build', 'deploy', 'notify-subscribers']:
            self.assertIn('refs/heads/main', self.jobs[name]['if'])

    def test_cloud_run_deploy_and_permissions_are_bounded(self):
        self.assertEqual(self.site['permissions'], {'contents': 'read'})
        build, deploy = self.jobs['build'], self.jobs['deploy']
        # actions: read lets the gate download the previous run's held-brief list.
        self.assertEqual(build['permissions'], {'actions': 'read', 'contents': 'read', 'id-token': 'write'})
        self.assertEqual(deploy['permissions'], {'contents': 'read', 'id-token': 'write'})
        self.assertEqual(deploy['timeout-minutes'], 30)
        upload = artifact_upload(build, 'static-site')
        self.assertEqual(upload['with']['retention-days'], 1)
        self.assertEqual(upload['with']['compression-level'], 0)
        auth = action(deploy, 'google-github-actions/auth')['with']
        self.assertEqual(auth['service_account'], 'threat-feed-site-publisher@craftedsignal-prod.iam.gserviceaccount.com')
        deploy_run = next(s['run'] for s in steps(deploy) if s.get('name') == 'Build, scan and deploy site image')
        for required in ['gcloud run services update feed-site-prod',
                         '--image "$image@$digest"', '--async', 'wait-ready.py',
                         'sha256:', 'europe-west1-docker.pkg.dev']:
            self.assertIn(required, deploy_run)
        self.assertNotIn('--revision-suffix', deploy_run)
        ready = (ROOT / 'site/tools/cloud-run/wait-ready.py').read_text()
        for required in ['observedGeneration','latestReadyRevisionName','latestCreatedRevisionName',
                         'captured_generation','expected_image',
                         "'gcloud','run','services','describe'"]:
            self.assertIn(required, ready)
        self.assertNotIn('operations', ready.split('def main():',1)[1])
        # The registry keeps the deployed site. A copy of it in a bucket was
        # 300 MB per publication that nothing read.
        for second_copy in ['gcloud storage', 'storage.googleapis.com', 'upload-snapshot.py']:
            self.assertNotIn(second_copy, deploy_run)
        self.assertNotIn('inventory', str(build) + str(deploy))
        self.assertFalse(any('deploy-pages' in s.get('uses', '') for s in steps(deploy)))
        action(deploy, 'aquasecurity/setup-trivy')
        scan = 'trivy image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1'
        self.assertIn(scan, deploy_run)
        self.assertLess(deploy_run.index(scan), deploy_run.index('docker push'))


    def test_deploy_resolves_only_the_exact_successfully_pushed_repository_digest(self):
        deploy_run = next(step['run'] for step in steps(self.jobs['deploy'])
                          if step.get('name') == 'Build, scan and deploy site image')
        self.assertNotIn('gcloud artifacts docker images describe', deploy_run)
        self.assertIn('docker image inspect "$image"', deploy_run)
        start = deploy_run.index('pushed=')
        end = deploy_run.index('gcloud run services update', start)
        script = deploy_run[start:end] + '\nprintf "%s" "$digest"\n'
        image = 'europe-west1-docker.pkg.dev/craftedsignal-prod/feed-site/feed-site:commit'
        root = image.rsplit(':',1)[0]
        good = 'sha256:' + 'a'*64
        cases = [(root+'@'+good, True), ('other.example/site@'+good, False),
                 (root+'@sha256:wrong', False), ('', False),
                 (root+'@'+good+'\n'+root+'@sha256:'+'b'*64, False)]
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory)/'docker'
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$PUSHED_DIGESTS"\n')
            fake.chmod(0o755)
            for pushed, allowed in cases:
                with self.subTest(pushed=pushed):
                    result = subprocess.run(['bash','-euo','pipefail','-c',script], text=True,
                        capture_output=True, env=os.environ | dict(image=image, PUSHED_DIGESTS=pushed,
                        PATH=directory+os.pathsep+os.environ.get('PATH','')))
                    self.assertEqual(result.returncode == 0, allowed, result.stderr)
                    if allowed:self.assertEqual(result.stdout,good)

    def test_stages_only_current_stix_before_pages_upload(self):
        build = self.jobs['build']
        stage = next(i for i, s in enumerate(steps(build)) if 'npm run stage-stix' in s.get('run', ''))
        upload = steps(build).index(artifact_upload(build, 'static-site'))
        self.assertLess(stage, upload)

    def test_stix_materialization_keeps_pr_credentials_isolated(self):
        validate = self.jobs['validate']
        self.assertFalse(any('google-github-actions/auth' in step.get('uses', '') for step in steps(validate)))
        public = next(step for step in steps(validate) if step.get('name') == 'Materialize public STIX for untrusted PR validation')
        self.assertIn('--public-only', public['run'])
        build = self.jobs['build']
        auth = action(build, 'google-github-actions/auth')
        self.assertEqual(auth['with']['service_account'], 'threat-feed-site-publisher@craftedsignal-prod.iam.gserviceaccount.com')
        materialize = next(i for i, step in enumerate(steps(build)) if step.get('name') == 'Materialize private STIX objects')
        validation = next(i for i, step in enumerate(steps(build)) if step.get('name') == 'Validate changed public artifacts')
        self.assertLess(materialize, validation)
        release = workflow('release.yml')['jobs']['release']
        archive = next(step for step in steps(release) if step.get('name') == 'Publish immutable public STIX archive')
        self.assertIn('publish-stix-archive.py', archive['run'])
        publisher = (ROOT / '.github/scripts/publish-stix-archive.py').read_text()
        self.assertIn('--latest=false', publisher)
        self.assertNotIn('--clobber', archive['run'])

    def test_canonical_feed_release_precedes_archive_tags(self):
        release = steps(workflow('release.yml')['jobs']['release'])
        names = [step.get('name') for step in release]
        # GitHub can select an archive as latest while no canonical release
        # exists, even when the archive is created with --latest=false.
        self.assertLess(names.index('Create Release'),
                        names.index('Publish immutable public STIX archive'))
        create = next(step for step in release if step.get('name') == 'Create Release')
        self.assertIn('--target "$COMMIT_SHA"', create['run'])
        self.assertIn('publish-feed-release.py', create['run'])

    def test_authentication_pins_the_providers_exact_allowed_audience(self):
        expected = 'projects/589210153874/locations/global/workloadIdentityPools/threat-feed-build/providers/github-main'
        authenticated = []
        for document in [self.site, workflow('release.yml')]:
            for job in document['jobs'].values():
                for step in steps(job):
                    if 'google-github-actions/auth' in step.get('uses', ''):
                        authenticated.append(step)
                        self.assertEqual(step['with'].get('audience'), expected)
        self.assertEqual(len(authenticated), 3)

    def test_skips_noop_schedules_and_bounds_notification_history(self):
        changes = self.jobs['changes']
        for name in ['site_changed', 'previous_sha', 'previous_comparable']:
            self.assertIn(name, changes['outputs'])
        for name, paths in [('changes', ['.github/workflows/site.yml']),
                            ('notify-subscribers', ['.github/scripts/build-dispatch-payload.py', 'site/content/briefs'])]:
            checkout = action(self.jobs[name], 'actions/checkout')['with']
            self.assertEqual(checkout['fetch-depth'], 1)
            for path in paths:
                self.assertIn(path, checkout['sparse-checkout'])
        self.assertEqual(self.jobs['build']['needs'], 'changes')
        self.assertIn("needs.changes.outputs.site_changed == 'true'", self.jobs['build']['if'])
        # The held-brief report can be repeated without effect and an
        # announcement cannot, so the report runs before the announcement.
        self.assertEqual(self.jobs['notify-subscribers']['needs'], ['changes', 'deploy', 'report-held-briefs'])
        comparison = next(s['run'] for s in steps(changes) if s.get('id') == 'diff')
        for path in ['.github/workflows/site.yml', '.github/scripts/install-hugo.sh',
                     '.github/scripts/install-feedcheck.py', '.github/scripts/check_taxonomy_links.py',
                     '.github/scripts/validate-and-index.sh',
                     '.github/scripts/materialize-feed.py', '.github/scripts/materialize-stix.py',
                     '.github/tooling/feedcheck.json']:
            self.assertIn(path, comparison)

    def test_pinned_hugo_is_shared_and_dependabot_managed(self):
        config = yaml.safe_load((ROOT / '.github/dependabot.yml').read_text())
        self.assertIn('/site/tools/hugo', [u['directory'] for u in config['updates']
                                         if u['package-ecosystem'] == 'docker'])
        dockerfile = (ROOT / 'site/tools/hugo/Dockerfile').read_text()
        self.assertRegex(dockerfile, r'(?m)^FROM ghcr\.io/gohugoio/hugo:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64} AS upstream$')
        self.assertIn('COPY --from=upstream /usr/bin/hugo /hugo', dockerfile)
        for name in ['validate', 'build']:
            with self.subTest(job=name):
                named = {step.get('name'): (i, step) for i, step in enumerate(steps(self.jobs[name]))}
                index, install = named['Install pinned Hugo']
                self.assertEqual(install['working-directory'], '.')
                self.assertIn('.github/scripts/install-hugo.sh "$RUNNER_TEMP/hugo"', install['run'])
                self.assertIn('"$RUNNER_TEMP" >> "$GITHUB_PATH"', install['run'])
                build_index, build = named['Build site']
                self.assertLess(index, build_index)
                self.assertIn('hugo --minify --gc', build['run'])
                self.assertFalse(any('actions-hugo' in step.get('uses', '') for step in steps(self.jobs[name])))

    def test_avoids_ineffective_hugo_resource_cache(self):
        for name in ['validate', 'build']:
            self.assertFalse(any('actions/cache' in s.get('uses', '') for s in steps(self.jobs[name])))

    def test_strict_history_rename_manifest_and_sitemap_gates(self):
        for name, base in [('validate', 'github.event.pull_request.base.sha'),
                           ('build', 'needs.changes.outputs.previous_sha')]:
            with self.subTest(job=name):
                job = self.jobs[name]
                # Only the feed checkout needs ancestry; tooling checkout is bounded.
                feed_checkout = next(s for s in steps(job) if 'actions/checkout' in s.get('uses', '')
                                     and s.get('with', {}).get('repository') != 'CraftedSignal/ti-bot')['with']
                self.assertEqual(feed_checkout['fetch-depth'], 0)
                self.assertEqual(feed_checkout['filter'], 'blob:none')
                named = {s['name']: (i, s) for i, s in enumerate(steps(job)) if 'name' in s}
                validation_index, validation = named['Validate changed public artifacts']
                self.assertIn(base, validation['env']['BASE_SHA'])
                self.assertEqual(validation['working-directory'], '.')
                if name == 'build':
                    # The production gate delegates the same diff, rename and STIX
                    # rules to the hold script, which is covered by its own tests.
                    self.assertIn('hold-invalid-briefs.py gate', validation['run'])
                    self.assertIn('--apply', validation['run'])
                    self.assertNotIn('--legacy', validation['run'])
                    self.assertLess(named['Download previous held-brief state'][0], validation_index)
                    self.assertLess(validation_index, named['Upload held-brief state'][0])
                    self.assertLess(validation_index, named['Build site'][0])
                    self.assertLess(named['Build site'][0], named['Shard generated sitemap'][0])
                    self.assertLess(named['Shard generated sitemap'][0],
                                    named['Validate generated sitemap and build Pagefind index'][0])
                    continue
                for required in ['git diff --find-renames --name-status -z --diff-filter=AMRD',
                                 "read -r -d ''", 'if [[ "$status" == D* ]]; then',
                                 'stix_changed=true', 'continue', '--previous-path', 'feedcheck --base-ref',
                                 'site/content/briefs/*.md', ':(exclude)site/content/briefs/_index.md',
                                 'site/static/stix.json', 'site/static/stix/**',
                                 'changed+=("site/static/stix/index.json")']:
                    self.assertIn(required, validation['run'])
                self.assertNotIn('--legacy', validation['run'])
                build_index = named['Build site'][0]
                shard_index, shard = named['Shard generated sitemap']
                sitemap_index, sitemap = named['Validate generated sitemap and build Pagefind index']
                self.assertLess(validation_index, build_index)
                self.assertLess(build_index, shard_index)
                self.assertLess(shard_index, sitemap_index)
                self.assertIn('python3 scripts/shard_sitemap.py public', shard['run'])
                self.assertIn('.github/scripts/validate-and-index.sh', sitemap['run'])
                helper = (ROOT / '.github/scripts/validate-and-index.sh').read_text()
                self.assertIn('feedcheck --generated-site site/public', helper)
                self.assertIn('python3 .github/scripts/check_taxonomy_links.py site/public', helper)
                self.assertIn("npx pagefind --site public --exclude-selectors '[data-pagefind-ignore], .pagefind-ignore'", helper)
                self.assertEqual(sitemap['working-directory'], '.')

    def test_tooling_is_public_digest_pinned_without_private_auth_or_source(self):
        manifest = json.loads((ROOT / '.github/tooling/feedcheck.json').read_text())
        self.assertRegex(manifest['source_sha'], r'^[0-9a-f]{40}$')
        self.assertRegex(manifest['sha256'], r'^[0-9a-f]{64}$')
        self.assertEqual(manifest['platform'], 'linux/amd64')
        self.assertEqual(manifest['url'], 'https://github.com/CraftedSignal/threat-feed/releases/download/feedcheck-'
                         + manifest['source_sha'] + '/feedcheck-linux-amd64')
        self.assertFalse(manifest['build']['cgo_enabled'])
        self.assertFalse(manifest['build']['buildvcs'])
        self.assertTrue(manifest['build']['trimpath'])
        for name in ['validate', 'build']:
            with self.subTest(job=name):
                job = self.jobs[name]
                install = next(s for s in steps(job) if s.get('name') == 'Install pinned public feed validator')
                self.assertEqual(install['working-directory'], '.')
                self.assertIn('python3 .github/scripts/install-feedcheck.py', install['run'])
                self.assertIn('"$RUNNER_TEMP/feedcheck"', install['run'])
                self.assertIn('"$RUNNER_TEMP" >> "$GITHUB_PATH"', install['run'])
                self.assertNotIn('secrets.', json.dumps(install))
                for step in steps(job):
                    self.assertNotEqual(step.get('with', {}).get('repository'), 'CraftedSignal/ti-bot')
                    self.assertNotIn('actions/setup-go', step.get('uses', ''))
                    self.assertNotIn('go run ./cmd/feedcheck', step.get('run', ''))

    def test_changed_artifact_script_preserves_rename_and_feed_cwd(self):
        # Run the actual workflow shell against real Git history in a standalone
        # feed checkout. The instrumented binary records exactly what CI invokes.
        script = next(s['run'] for s in steps(self.jobs['validate'])
                      if s.get('name') == 'Validate changed public artifacts')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, text=True).strip()
            git('init', '-q')
            git('config', 'user.email', 'test@example.test')
            git('config', 'user.name', 'Workflow Test')
            old = root / 'site/content/briefs/old.md'
            old.parent.mkdir(parents=True)
            old.write_text('unchanged brief for exact rename detection\n')
            git('add', '.')
            git('commit', '-qm', 'old path')
            base = git('rev-parse', 'HEAD')
            new = old.with_name('new.md')
            old.rename(new)
            git('add', '-A')
            git('commit', '-qm', 'rename brief')
            current = git('rev-parse', 'HEAD')
            bin_dir = root / 'bin'
            bin_dir.mkdir()
            binary = bin_dir / 'feedcheck'
            binary.write_text('#!/usr/bin/env python3\nimport os,sys,json\n'
                              'open(os.environ["CAPTURE"],"w").write(json.dumps({"cwd":os.getcwd(),"args":sys.argv[1:]}))\n')
            binary.chmod(0o755)
            capture = root / 'capture.json'
            env = dict(os.environ, BASE_SHA=base, CURRENT_SHA=current, CAPTURE=str(capture),
                       PATH=str(bin_dir) + os.pathsep + os.environ['PATH'])
            subprocess.run(['bash', '-euo', 'pipefail', '-c', script], cwd=root, env=env, check=True)
            called = json.loads(capture.read_text())
            self.assertEqual(Path(called['cwd']).resolve(), root.resolve())
            self.assertEqual(called['args'], ['--base-ref', base, '--previous-path',
                                             'site/content/briefs/new.md=site/content/briefs/old.md',
                                             'site/content/briefs/new.md'])

    def test_changed_artifact_validation_fails_if_git_diff_fails(self):
        # A failed diff must never be treated as an empty list of changes.
        for job, expected in [('validate', 42), ('build', 1)]:
            with self.subTest(job=job), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                shutil.copy(ROOT / '.github/scripts/hold-invalid-briefs.py', root / 'hold-invalid-briefs.py')
                (root / '.github/scripts').mkdir(parents=True)
                (root / 'hold-invalid-briefs.py').rename(root / '.github/scripts/hold-invalid-briefs.py')
                subprocess.run(['git', 'init', '-q'], cwd=root, check=True)
                subprocess.run(['git', 'config', 'user.email', 'test@example.test'], cwd=root, check=True)
                subprocess.run(['git', 'config', 'user.name', 'Workflow Test'], cwd=root, check=True)
                (root / 'file').write_text('test')
                subprocess.run(['git', 'add', '.'], cwd=root, check=True)
                subprocess.run(['git', 'commit', '-qm', 'test'], cwd=root, check=True)
                sha = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
                bin_dir = root / 'bin'
                bin_dir.mkdir()
                real_git = subprocess.check_output(['which', 'git'], text=True).strip()
                proxy = bin_dir / 'git'
                proxy.write_text('#!/bin/bash\nif [[ "$1" == diff ]]; then exit 42; fi\nexec "' + real_git + '" "$@"\n')
                proxy.chmod(0o755)
                script = next(s['run'] for s in steps(self.jobs[job])
                              if s.get('name') == 'Validate changed public artifacts')
                env = dict(os.environ, BASE_SHA=sha, CURRENT_SHA=sha, HAD_GATE='false',
                           ASSUME_NO_HELD='false', RUNNER_TEMP=str(root / 'tmp'),
                           PATH=str(bin_dir) + os.pathsep + os.environ['PATH'])
                (root / 'tmp').mkdir()
                result = subprocess.run(['bash', '-euo', 'pipefail', '-c', script],
                                        cwd=root, env=env, capture_output=True, text=True)
                # The pull-request step surfaces git's status; the gate fails closed.
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_initial_history_free_commit_validates_without_parent_revision(self):
        script = next(step['run'] for step in steps(self.jobs['validate'])
                      if step.get('name') == 'Validate changed public artifacts')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, text=True).strip()
            git('init', '-q')
            git('config', 'user.email', 'test@example.test')
            git('config', 'user.name', 'Workflow Test')
            brief = root/'site/content/briefs/new.md'
            brief.parent.mkdir(parents=True)
            brief.write_text('initial public snapshot')
            git('add', '.')
            git('commit', '-qm', 'initial snapshot')
            current = git('rev-parse', 'HEAD')
            binary = root/'bin/feedcheck'
            binary.parent.mkdir()
            binary.write_text('#!/usr/bin/env python3\nimport os,sys,json\nopen(os.environ["CAPTURE"],"w").write(json.dumps(sys.argv[1:]))\n')
            binary.chmod(0o755)
            capture = root/'capture.json'
            env = dict(os.environ, BASE_SHA='', CURRENT_SHA=current, CAPTURE=str(capture),
                       PATH=str(binary.parent) + os.pathsep + os.environ['PATH'])
            subprocess.run(['bash', '-euo', 'pipefail', '-c', script], cwd=root, env=env, check=True)
            self.assertEqual(json.loads(capture.read_text()), ['site/content/briefs/new.md'])

    def test_failing_brief_is_held_back_and_reported(self):
        build, notify, report = self.jobs['build'], self.jobs['notify-subscribers'], self.jobs['report-held-briefs']
        named = {s['name']: s for s in steps(build) if 'name' in s}
        gate = named['Validate changed public artifacts']
        self.assertEqual(gate['id'], 'gate')
        self.assertIn('--apply', gate['run'])
        self.assertIn('--previous-had-gate', gate['run'])
        self.assertIn('--assume-no-held', gate['run'])
        self.assertIn('inputs.assume_no_held_briefs', gate['env']['ASSUME_NO_HELD'])
        self.assertEqual(triggers(self.site)['workflow_dispatch']['inputs']['assume_no_held_briefs']['default'], False)
        download = named['Download previous held-brief state']
        self.assertEqual(download['env']['PREVIOUS_RUN_ID'], '${{ needs.changes.outputs.previous_run_id }}')
        self.assertIn('gh run download', download['run'])
        self.assertIn('hold-invalid-briefs.py', download['run'])
        # A missing artifact must not fail the download step; the script decides.
        self.assertIn('||', download['run'])
        # The build passes its list to the later jobs of the same run only.
        self.assertEqual(artifact_upload(build, 'held-briefs-run')['with']['retention-days'], 1)
        self.assertIn('previous_run_id', self.jobs['changes']['outputs'])
        for name in ['held_count', 'held_changed']:
            self.assertIn(name, build['outputs'])
        # The pull-request job still validates strictly with the validator itself.
        validate = next(s for s in steps(self.jobs['validate']) if s.get('name') == 'Validate changed public artifacts')
        self.assertIn('feedcheck --base-ref', validate['run'])
        self.assertNotIn('hold-invalid-briefs', validate['run'])
        self.assertNotIn('hold-invalid-briefs', json.dumps(self.jobs['validate']))
        # Subscribers hear about held briefs only once they are released.
        self.assertIn('.github/scripts/hold-invalid-briefs.py',
                      action(notify, 'actions/checkout')['with']['sparse-checkout'])
        self.assertEqual(action(notify, 'actions/download-artifact')['with']['name'], 'held-briefs-run')
        find = next(s['run'] for s in steps(notify) if s.get('id') == 'briefs')
        self.assertLess(find.index('git diff --name-only --diff-filter=A'), find.index('notify-set'))
        self.assertLess(find.index('notify-set'), find.index('count="$(wc -l'))
        # The report job may only touch issues and read the run.
        self.assertEqual(report['permissions'], {'issues': 'write', 'actions': 'read'})
        self.assertEqual(report['needs'], ['build', 'deploy'])
        # It runs while anything is held and whenever the list changed, so a
        # held brief that was deleted still updates the issue.
        for term in ["github.ref == 'refs/heads/main'", "needs.deploy.result == 'success'",
                     "needs.build.outputs.held_count != '0' || needs.build.outputs.held_changed == 'true'"]:
            self.assertIn(term, report['if'])
        # The report runs before the announcement and may be skipped, but not fail.
        for term in ['!cancelled()', "github.ref == 'refs/heads/main'", "needs.deploy.result == 'success'",
                     "needs.report-held-briefs.result == 'success' || needs.report-held-briefs.result == 'skipped'"]:
            self.assertIn(term, notify['if'])
        script = next(s['run'] for s in steps(report) if 'tracking issue' in s.get('name', ''))
        for term in ['gh label create', 'gh issue create', 'gh issue edit', 'gh issue comment', 'gh issue close',
                     'held-brief']:
            self.assertIn(term, script)
        # A repeated run must not comment again: the comment follows a changed text.
        self.assertLess(script.index('gh issue view'), script.index('gh issue edit'))
        self.assertLess(script.index('gh issue edit'), script.index('gh issue comment'))
        # Only the last job, after every other job succeeded, publishes the
        # list that the next run starts from.
        record = self.jobs['record-held-briefs']
        self.assertEqual(record['needs'], ['build', 'deploy', 'notify-subscribers', 'report-held-briefs'])
        for term in ['!cancelled()', "github.ref == 'refs/heads/main'", "needs.deploy.result == 'success'",
                     "needs.notify-subscribers.result == 'success'",
                     "needs.report-held-briefs.result == 'success' || needs.report-held-briefs.result == 'skipped'"]:
            self.assertIn(term, record['if'])
        self.assertEqual(record['permissions'], {})
        self.assertEqual(action(record, 'actions/download-artifact')['with']['name'], 'held-briefs-run')
        self.assertEqual(artifact_upload(record, 'held-briefs')['with']['retention-days'], 90)
        publishers = [name for name, job in self.jobs.items() for step in steps(job)
                      if 'actions/upload-artifact' in step.get('uses', '') and step['with']['name'] == 'held-briefs']
        self.assertEqual(publishers, ['record-held-briefs'])
        # Every action stays pinned to a SHA.
        for job in self.jobs.values():
            for step in steps(job):
                if 'uses' in step:
                    self.assertRegex(step['uses'], r'@[0-9a-f]{40}$')

    def test_previous_deployment_agrees_with_the_newest_held_brief_list(self):
        # Ways this lookup can go wrong, written down before the code:
        # 1. Right after a run finishes, the run listing can still miss it for a
        #    few seconds while its held-brief list is already published. The
        #    listed commit is then older than the list's commit: the gate would
        #    refuse the list, and the previous run's briefs would be announced
        #    a second time. The list's commit is the previous deployment.
        # 2. Runs that found nothing to deploy follow the run that published the
        #    list. The listed commit is then the newer one and stays the base.
        # 3. No list was published yet: the listed commit stands alone.
        # 4. The two commits cannot be compared, or their histories diverged:
        #    nothing is guessed, the gate decides on the unchanged values.
        # 5. A list published by a pull request run is never used.
        # 6. A failed lookup of the list, or of the run that published it, fails
        #    the step instead of falling back to an older list or to none.
        script = next(s['run'] for s in steps(self.jobs['changes'])
                      if s.get('name') == 'Find previous successful production run')
        older, newer, head = 'a' * 40, 'b' * 40, 'c' * 40
        fake_gh = r"""#!/usr/bin/env python3
import json, os, subprocess, sys
args, path, query, i = sys.argv[1:], None, None, 1
assert args[0] == 'api', args
while i < len(args):
    if args[i] in ('-X', '-f'):
        i += 2
    elif args[i] == '--jq':
        query, i = args[i + 1], i + 2
    else:
        path, i = args[i], i + 1
answers = json.load(open(os.environ['FAKE_GH_ANSWERS']))
key = next((k for k in answers if path.endswith(k)), None)
if key is None or answers[key] is None:
    sys.stderr.write('gh: Not Found (HTTP 404)\n')
    sys.exit(1)
body = json.dumps(answers[key])
if query is None:
    sys.stdout.write(body)
    sys.exit(0)
sys.exit(subprocess.run(['jq', '-r', query], input=body, text=True).returncode)
"""

        def listed(sha):
            return {'workflow_runs': [{'event': 'pull_request', 'head_sha': 'f' * 40},
                                      {'event': 'push', 'head_sha': sha}]}

        def lists(*run_ids):
            return {'artifacts': [{'expired': False, 'workflow_run': {'id': run_id, 'head_branch': 'main'}}
                                  for run_id in run_ids]}

        def run(event, sha):
            return {'conclusion': 'success', 'event': event, 'head_sha': sha}

        def relation(status):
            return {'status': status}

        cases = {
            'run listing lags behind the list': (
                {'site.yml/runs': listed(older), 'actions/artifacts': lists(111, 222),
                 'actions/runs/222': run('push', newer), 'actions/runs/111': run('push', older),
                 f'compare/{older}...{newer}': relation('ahead'),
                 f'compare/{newer}...{head}': relation('ahead'),
                 f'compare/{older}...{head}': relation('ahead')},
                {'sha': newer, 'comparable': 'true', 'run_id': '222'}),
            'quiet runs follow the list': (
                {'site.yml/runs': listed(newer), 'actions/artifacts': lists(111),
                 'actions/runs/111': run('schedule', older),
                 f'compare/{newer}...{older}': relation('behind'),
                 f'compare/{newer}...{head}': relation('ahead')},
                {'sha': newer, 'comparable': 'true', 'run_id': '111'}),
            'list and listing agree': (
                {'site.yml/runs': listed(older), 'actions/artifacts': lists(111),
                 'actions/runs/111': run('workflow_dispatch', older),
                 f'compare/{older}...{head}': relation('identical')},
                {'sha': older, 'comparable': 'true', 'run_id': '111'}),
            'no list yet': (
                {'site.yml/runs': listed(older), 'actions/artifacts': lists(),
                 f'compare/{older}...{head}': relation('ahead')},
                {'sha': older, 'comparable': 'true', 'run_id': ''}),
            'commits cannot be compared': (
                {'site.yml/runs': listed(older), 'actions/artifacts': lists(222),
                 'actions/runs/222': run('push', newer),
                 f'compare/{older}...{head}': relation('ahead')},
                {'sha': older, 'comparable': 'true', 'run_id': '222'}),
            'histories diverged': (
                {'site.yml/runs': listed(older), 'actions/artifacts': lists(222),
                 'actions/runs/222': run('push', newer),
                 f'compare/{older}...{newer}': relation('diverged'),
                 f'compare/{older}...{head}': relation('ahead')},
                {'sha': older, 'comparable': 'true', 'run_id': '222'}),
            'list from a pull request run': (
                {'site.yml/runs': listed(older), 'actions/artifacts': lists(111, 222),
                 'actions/runs/222': run('pull_request', newer), 'actions/runs/111': run('push', older),
                 f'compare/{older}...{head}': relation('ahead')},
                {'sha': older, 'comparable': 'true', 'run_id': '111'}),
            'list lookup fails': (
                {'site.yml/runs': listed(older), 'actions/artifacts': None,
                 f'compare/{older}...{head}': relation('ahead')},
                None),
            'lookup of the newest list run fails': (
                {'site.yml/runs': listed(older), 'actions/artifacts': lists(111, 222),
                 'actions/runs/222': None, 'actions/runs/111': run('push', older),
                 f'compare/{older}...{head}': relation('ahead')},
                None),
        }
        for name, (answers, expected) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / 'bin').mkdir()
                (root / 'bin/gh').write_text(fake_gh)
                (root / 'bin/gh').chmod(0o755)
                (root / 'answers.json').write_text(json.dumps(answers))
                output = root / 'output'
                output.touch()
                env = dict(os.environ, GITHUB_REPOSITORY='example/feed', GITHUB_SHA=head,
                           GITHUB_OUTPUT=str(output), FAKE_GH_ANSWERS=str(root / 'answers.json'),
                           PATH=str(root / 'bin') + os.pathsep + os.environ['PATH'])
                result = subprocess.run(['bash', '-c', script], cwd=root, env=env,
                                        capture_output=True, text=True)
                if expected is None:
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    continue
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                written = dict(line.split('=', 1) for line in output.read_text().splitlines())
                self.assertEqual(written, expected, result.stdout + result.stderr)

    def test_website_does_not_own_go_source_or_dependencies(self):
        self.assertFalse((ROOT / 'go.mod').exists())
        self.assertFalse((ROOT / 'go.sum').exists())
        for directory in ['cmd', 'internal', 'pkg']:
            self.assertEqual(list((ROOT / directory).rglob('*.go')), [])


class GeneralWorkflowContracts(unittest.TestCase):
    def test_secret_scanning_uses_bounded_pull_request_history(self):
        scan = workflow('security.yml')['jobs']['secrets-scan']
        checkout = action(scan, 'actions/checkout')['with']
        self.assertIsNotNone(checkout.get('fetch-depth'))
        self.assertNotEqual(checkout['fetch-depth'], 0)
        self.assertTrue(any('git fetch --no-tags --depth=1' in s.get('run', '') and 'BASE_SHA' in s.get('run', '') for s in steps(scan)))

    def test_general_ci_gates_prs_without_repeating_on_merge(self):
        # Go lint moved with Go source; website contract/security checks remain.
        self.assertFalse((ROOT / '.github/workflows/lint.yml').exists())
        for name in ['test.yml', 'codeql.yml', 'security.yml']:
            event = triggers(workflow(name))
            self.assertNotIn('push', event)
            self.assertIn('pull_request', event)
            self.assertIn('workflow_dispatch', event)

    def test_required_checks_emit_on_documentation_only_pull_requests(self):
        for name in ['test.yml', 'codeql.yml', 'security.yml', 'site.yml']:
            event = triggers(workflow(name))['pull_request']
            self.assertNotIn('paths', event, name)
            self.assertNotIn('paths-ignore', event, name)

    def test_security_analysis_retains_scheduled_static_code_drift_checks(self):
        for name in ['codeql.yml', 'security.yml']:
            self.assertTrue(triggers(workflow(name))['schedule'])
        analysis = workflow('codeql.yml')['jobs']['analyze']
        languages = action(analysis, 'github/codeql-action/init')['with']['languages']
        self.assertIn('javascript-typescript', languages)
        self.assertNotEqual(languages, 'go')
        self.assertNotIn('govulncheck', workflow('security.yml')['jobs'])


if __name__ == '__main__':
    unittest.main()
