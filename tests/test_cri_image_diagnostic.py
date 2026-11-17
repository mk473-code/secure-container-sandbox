import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('check_cri_image', Path('scripts/check-cri-image.py'))
diag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diag)
ID = 'a' * 64


class TestCRIImageDiagnostic(unittest.TestCase):
    def payload(self):
        return {'status': {'id': ID, 'image': {'image': 'sha256:123', 'userSpecifiedImage': 'secure-container-sandbox:v5'}},
                'info': {'runtimeSpec': {'annotations': {}}, 'config': {'envs': [{'key': 'PASSWORD', 'value': 'do-not-print'}]}}}

    def test_digest_only_does_not_use_user_specified_image_as_plugin_proof(self):
        result = diag.summarize(self.payload(), ID)
        self.assertFalse(result['candidate_matches_existing_image_substring_rule'])
        self.assertEqual(result['plugin_0_7_6_image_candidate'], 'sha256:123')
        self.assertNotIn('do-not-print', str(result))

    def test_legacy_annotation_supplies_plugin_fallback(self):
        payload = self.payload()
        payload['info']['runtimeSpec']['annotations']['io.kubernetes.cri.image-name'] = 'secure-container-sandbox:v5'
        result = diag.summarize(payload, ID)
        self.assertTrue(result['candidate_matches_existing_image_substring_rule'])

    def test_actual_status_name_is_used(self):
        payload = self.payload()
        payload['status']['image']['image'] = 'secure-container-sandbox:v5'
        self.assertTrue(diag.summarize(payload, ID)['candidate_matches_existing_image_substring_rule'])

    def test_identity_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            diag.summarize(self.payload(), 'b' * 64)

    def test_non_image_annotation_omitted(self):
        payload = self.payload()
        payload['info']['runtimeSpec']['annotations']['io.kubernetes.cri.image-name'] = 'password=secret with spaces'
        result = diag.summarize(payload, ID)
        self.assertEqual(result['plugin_0_7_6_image_candidate'], '[non-image value omitted]')
        self.assertNotIn('password', str(result))
