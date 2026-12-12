"""The publisher must upload exact immutable objects without bucket listing."""
import base64
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
import urllib.error
import urllib.parse

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('upload_site_snapshot', ROOT/'site/tools/cloud-run/upload-snapshot.py')
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class SnapshotUploadTests(unittest.TestCase):
    def setUp(self):
        self.content = b'immutable gzip snapshot bytes'
        self.name = 'site-snapshots/' + 'a'*40 + '/' + hashlib.sha256(self.content).hexdigest() + '/site.tar.gz'
        self.metadata = dict(bucket=MODULE.BUCKET, name=self.name, generation='123', size=str(len(self.content)),
                             md5Hash=base64.b64encode(hashlib.md5(self.content).digest()).decode())

    def upload(self, opener):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'site.tar.gz'
            path.write_bytes(self.content)
            return MODULE.upload_file(path, self.name, 'private-test-token', opener)

    def test_exact_media_upload_has_create_precondition_and_never_lists(self):
        requests = []
        def opener(request, timeout):
            requests.append(request)
            self.assertEqual(request.get_method(), 'POST')
            parsed = urllib.parse.urlsplit(request.full_url)
            self.assertEqual(parsed.netloc, 'storage.googleapis.com')
            self.assertEqual(parsed.path, '/upload/storage/v1/b/'+MODULE.BUCKET+'/o')
            self.assertEqual(urllib.parse.parse_qs(parsed.query),
                             dict(uploadType=['media'], name=[self.name], ifGenerationMatch=['0']))
            self.assertEqual(request.get_header('Authorization'), 'Bearer private-test-token')
            self.assertEqual(request.get_header('Content-length'), str(len(self.content)))
            self.assertEqual(request.data.read(), self.content)
            return io.BytesIO(json.dumps(self.metadata).encode())
        self.assertEqual(self.upload(opener)['generation'], '123')
        self.assertEqual(len(requests), 1)

    def test_existing_object_is_verified_without_overwrite(self):
        requests = []
        def opener(request, timeout):
            requests.append(request)
            if request.get_method() == 'POST':
                raise urllib.error.HTTPError(request.full_url, 412, 'Precondition failed', {}, None)
            self.assertEqual(request.get_method(), 'GET')
            parsed = urllib.parse.urlsplit(request.full_url)
            self.assertEqual(parsed.path, '/storage/v1/b/'+MODULE.BUCKET+'/o/'+urllib.parse.quote(self.name, safe=''))
            self.assertEqual(urllib.parse.parse_qs(parsed.query), {'alt':['media']})
            return io.BytesIO(self.content)
        self.assertEqual(self.upload(opener), {'existing': True})
        self.assertEqual([r.get_method() for r in requests], ['POST', 'GET'])

    def test_existing_object_corruption_fails_closed(self):
        for data in [b'x'*len(self.content), self.content+b'x', self.content[:-1]]:
            with self.subTest(data=data):
                def opener(request, timeout):
                    if request.get_method() == 'POST':
                        raise urllib.error.HTTPError(request.full_url, 412, 'Precondition failed', {}, None)
                    return io.BytesIO(data)
                with self.assertRaisesRegex(ValueError, 'existing.*integrity'):
                    self.upload(opener)

    def test_upload_metadata_must_match_exact_name_size_generation_and_md5(self):
        for changed in [dict(bucket='other'), dict(name='wrong'), dict(size='1'), dict(generation='0'), dict(md5Hash='wrong')]:
            with self.subTest(changed=changed):
                def opener(request, timeout):
                    return io.BytesIO(json.dumps(self.metadata | changed).encode())
                with self.assertRaisesRegex(ValueError, 'metadata'):
                    self.upload(opener)

    def test_other_failures_do_not_fall_back_or_expose_token(self):
        def opener(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 403, 'Forbidden', {}, None)
        with self.assertRaises(urllib.error.HTTPError) as raised:
            self.upload(opener)
        self.assertNotIn('private-test-token', str(raised.exception))

    def test_rejects_non_snapshot_names_before_network(self):
        for name in ['site-snapshots/../secret', 'objects/sha256/'+'a'*64+'.json', self.name+'?x=1']:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)/'site.tar.gz'
                path.write_bytes(self.content)
                with self.assertRaisesRegex(ValueError, 'snapshot object name'):
                    MODULE.upload_file(path, name, 'token', lambda *_: self.fail('unexpected network'))


if __name__ == '__main__':
    unittest.main()
