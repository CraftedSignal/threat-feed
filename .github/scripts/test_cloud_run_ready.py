"""Readiness must identify the exact image and reconciled service generation."""
import copy
import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location('cloud_run_ready', Path(__file__).resolve().parents[2]/'site/tools/cloud-run/wait-ready.py')
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class CloudRunReadinessTests(unittest.TestCase):
    def setUp(self):
        self.image = 'europe-west1-docker.pkg.dev/craftedsignal-prod/feed-site/feed-site:commit@sha256:'+'a'*64
        self.service = dict(metadata=dict(generation=7),
            spec=dict(template=dict(spec=dict(containers=[dict(image=self.image)]))),
            status=dict(observedGeneration=7,latestCreatedRevisionName='generated-00007-abc',
                        latestReadyRevisionName='generated-00007-abc',conditions=[dict(type='Ready',status='True')]))

    def test_exact_ready_image_and_generation_pass_without_a_named_revision(self):
        self.assertEqual(MODULE.readiness(self.service,self.image,None), (7,True,'generated-00007-abc'))

    def test_old_image_does_not_capture_or_pass(self):
        current = copy.deepcopy(self.service)
        current['spec']['template']['spec']['containers'][0]['image'] = self.image.replace('a'*64,'b'*64)
        self.assertEqual(MODULE.readiness(current,self.image,None), (None,False,''))

    def test_unreconciled_generation_pending_revision_or_ready_false_do_not_pass(self):
        for change in [dict(observedGeneration=6),dict(observedGeneration=None),
                       dict(latestReadyRevisionName='older-00006'),dict(latestCreatedRevisionName=''),
                       dict(conditions=[dict(type='Ready',status='Unknown')]),
                       dict(conditions=[dict(type='Ready',status='False')])]:
            with self.subTest(change=change):
                current = copy.deepcopy(self.service);current['status'].update(change)
                generation,ready,_=MODULE.readiness(current,self.image,None)
                self.assertEqual(generation,7);self.assertFalse(ready)

    def test_changed_generation_or_image_after_capture_fails_closed(self):
        for changed in ['generation','image']:
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError,'changed'):
                current=copy.deepcopy(self.service)
                if changed=='generation':current['metadata']['generation']=8
                else:current['spec']['template']['spec']['containers'][0]['image']='another-image'
                MODULE.readiness(current,self.image,7)

    def test_bad_metadata_generation_cannot_be_captured(self):
        for bad in [None,True,0,'invalid']:
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError,'generation'):
                current=copy.deepcopy(self.service);current['metadata']['generation']=bad
                MODULE.readiness(current,self.image,None)


if __name__ == '__main__':unittest.main()
