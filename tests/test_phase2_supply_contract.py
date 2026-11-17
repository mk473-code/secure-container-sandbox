import json
import unittest
from unittest.mock import patch, Mock

from phase2.supply import trivy_scan
from phase2.intelligence import retained_inputs, summarize


class SupplyContractTests(unittest.TestCase):
    def scan(self, report, mode='source', code=0):
        with patch('phase2.supply.shutil.which', return_value='/fixture-trivy'), patch('phase2.supply.subprocess.run') as run:
            run.return_value = Mock(returncode=code, stdout=json.dumps(report))
            return trivy_scan('.', mode)

    def envelope(self, **entry):
        return {'SchemaVersion': 2, 'ArtifactName': 'fixture', 'Results': [{'Target': 'fixture', 'Class': 'lang-pkgs', **entry}]}

    def test_empty_object_never_passes(self):
        self.assertEqual(self.scan({})['result'], 'error')

    def test_nonobject_never_passes(self):
        for value in ([], None, 'text', 123):
            self.assertEqual(self.scan(value)['result'], 'error')

    def test_unknown_schema_never_passes(self):
        self.assertEqual(self.scan({'SchemaVersion': 99, 'ArtifactName': 'fixture', 'Results': []})['result'], 'error')

    def test_no_assessed_target_is_unassessed(self):
        self.assertEqual(self.scan({'SchemaVersion': 2, 'ArtifactName': 'fixture', 'Results': []})['result'], 'unassessed')

    def test_malformed_findings_never_pass(self):
        for findings in ({'x': 1}, ['text'], [None]):
            self.assertEqual(self.scan(self.envelope(Vulnerabilities=findings))['result'], 'error')

    def test_unknown_severity_never_passes(self):
        self.assertEqual(self.scan(self.envelope(Vulnerabilities=[{'Severity': 'IMPOSSIBLE'}]))['result'], 'error')

    def test_explicit_clean_assessment_passes_supported_contract(self):
        result = self.scan(self.envelope(Vulnerabilities=None))
        self.assertEqual(result['result'], 'PASS')
        self.assertEqual(result['mode'], 'source')
        self.assertEqual(result['target'], '.')

    def test_high_finding_blocks(self):
        result = self.scan(self.envelope(Vulnerabilities=[{'Severity': 'HIGH', 'VulnerabilityID': 'fixture'}]))
        self.assertEqual(result['result'], 'BLOCK')

    def test_unavailable_and_error_keep_source_identity(self):
        with patch('phase2.supply.shutil.which', return_value=None):
            result = trivy_scan('fixture', 'image')
        self.assertEqual(result['target'], 'fixture')
        self.assertEqual(result['mode'], 'image')
        self.assertEqual(self.scan({}, code=1)['mode'], 'source')

    def test_latest_scan_per_target_not_counted_twice(self):
        report = {'mode': 'image', 'target': 'fixture', 'available': True, 'result': 'BLOCK',
                  'vulnerabilities': [{'VulnerabilityID': 'fixture', 'Severity': 'HIGH'}]}
        inputs = retained_inputs([report, report], [])
        self.assertEqual(len(inputs['vulnerabilities']), 1)
        self.assertEqual(summarize([], [], **inputs)['risk']['factors']['known_vulnerabilities'], 5)

    def test_later_failure_not_masked_by_old_pass(self):
        reports = [{'mode': 'image', 'target': 'fixture', 'available': True, 'result': 'PASS', 'vulnerabilities': []},
                   {'mode': 'image', 'target': 'fixture', 'available': True, 'result': 'error'}]
        inputs = retained_inputs(reports, [])
        self.assertEqual(inputs['evidence_sources']['assessed_scan_targets'], 0)
        self.assertEqual(inputs['evidence_sources']['unassessed_scan_targets'], 1)

    def test_unidentified_historical_reports_not_promoted(self):
        inputs = retained_inputs([{'result': 'BLOCK', 'vulnerabilities': [{'Severity': 'HIGH'}]}], [])
        self.assertEqual(inputs['vulnerabilities'], [])

    def test_static_policy_and_secret_factors_counted(self):
        report = {'mode': 'source', 'target': 'fixture', 'available': True, 'result': 'BLOCK',
                  'vulnerabilities': [], 'secret_count': 1}
        inputs = retained_inputs([report], [{'violations': [{'reason': 'fixture'}]}])
        result = summarize([], [], **inputs)
        self.assertEqual(result['risk']['factors']['policy_violations'], 10)
        self.assertTrue(result['evidence_sources']['posture_report_available'])

    def test_later_unavailable_invalidates_old_scan(self):
        reports = [{'mode': 'image', 'target': 'fixture', 'available': True, 'result': 'PASS', 'vulnerabilities': []},
                   {'mode': 'image', 'target': 'fixture', 'available': False, 'result': 'unavailable'}]
        inputs = retained_inputs(reports, [])
        self.assertEqual(inputs['evidence_sources']['assessed_scan_targets'], 0)
        self.assertEqual(inputs['evidence_sources']['unassessed_scan_targets'], 1)
