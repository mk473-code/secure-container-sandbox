import unittest
from phase2.investigation import analytics, timeline


class InvestigationTests(unittest.TestCase):
    def test_empty_measurements_unknown(self):
        result = analytics([], [])
        self.assertEqual(result['daily_utc'], [])
        self.assertIsNone(result['response_measurements']['success_fraction'])
        self.assertIsNone(result['event_to_intake']['mean_seconds'])
        self.assertIsNone(result['accuracy']['false_positive_rate'])

    def test_daily_counts_normalized_to_utc(self):
        result = analytics([{'time': '2026-11-17T01:00:00+05:30', 'severity': 'CRITICAL'}], [])
        self.assertEqual(result['daily_utc'], [{'day': '2026-11-16', 'events': 1, 'incidents': 0, 'critical': 1}])

    def test_dry_run_and_observation_excluded_from_success_rate(self):
        result = analytics([], [{'dry_run': True, 'result': 'response_complete', 'duration_seconds': 10},
                                {'dry_run': False, 'result': 'observed_only', 'duration_seconds': 20}])
        self.assertEqual(result['response_measurements']['sample_size'], 0)
        self.assertIsNone(result['response_measurements']['mean_duration_seconds'])

    def test_retained_response_samples_and_bad_durations(self):
        result = analytics([], [{'dry_run': False, 'result': 'response_complete', 'duration_seconds': 2},
                                {'dry_run': False, 'result': 'response_failed', 'duration_seconds': float('nan')},
                                {'dry_run': False, 'result': 'response_failed', 'duration_seconds': -1}])
        self.assertEqual(result['response_measurements']['sample_size'], 3)
        self.assertEqual(result['response_measurements']['success_fraction'], 1 / 3)
        self.assertEqual(result['response_measurements']['duration_sample_size'], 1)
        self.assertEqual(result['response_measurements']['mean_duration_seconds'], 2)

    def test_ingestion_is_paired_not_detection_accuracy(self):
        result = analytics([{'time': '2026-11-17T00:00:00Z', 'received_at': '2026-11-17T00:00:02Z'}], [])
        self.assertEqual(result['event_to_intake']['mean_seconds'], 2)
        self.assertIn('not kernel detection latency', result['event_to_intake']['note'])

    def test_negative_missing_invalid_clock_pairs_not_zero(self):
        result = analytics([{'time': '2026-11-17T00:00:02Z', 'received_at': '2026-11-17T00:00:00Z'},
                            {'time': 'bad'}, {}], [])
        self.assertEqual(result['event_to_intake']['unusable_pairs'], 3)
        self.assertIsNone(result['event_to_intake']['mean_seconds'])
        self.assertEqual(result['invalid_record_timestamps'], 2)

    def test_pod_name_never_resolves_workload_identity(self):
        result = analytics([{'namespace': 'fixture', 'pod': 'same-name'}], [])
        self.assertFalse(result['workloads'][0]['identity_resolved'])
        self.assertIsNone(result['workloads'][0]['pod_uid'])

    def test_workloads_correlate_immutable_uid(self):
        result = analytics([{'namespace': 'fixture', 'pod_uid': 'uid-a'}],
                           [{'namespace': 'fixture', 'old_pod_uid': 'uid-a', 'result': 'response_failed'}])
        self.assertEqual(len(result['workloads']), 1)
        self.assertEqual(result['workloads'][0]['response_failures'], 1)

    def test_timeline_exact_id_no_output_based_correlation(self):
        result = timeline('a', [{'event_id': 'other', 'output': 'a'}, {'event_id': 'a', 'time': '2026-11-17T00:00:00Z'}], [], [], [])
        self.assertEqual(len(result['timeline']), 1)
        self.assertEqual(result['timeline'][0]['kind'], 'event')

    def test_timeline_sorts_and_marks_invalid_time(self):
        result = timeline('a', [{'event_id': 'a', 'time': 'invalid'}],
                          [{'event_id': 'a', 'time': '2026-11-17T00:00:01Z'}],
                          [{'event_id': 'a', 'time': '2026-11-17T00:00:02Z', 'state': 'resolved'},
                           {'event_id': 'a', 'time': '2026-11-17T00:00:00Z', 'state': 'open'}], [])
        self.assertEqual(result['latest_recorded_lifecycle'], 'resolved')
        self.assertIsNone(result['timeline'][-1]['time'])

    def test_unknown_note_time_does_not_override_lifecycle(self):
        result = timeline('a', [], [], [{'event_id': 'a', 'time': 'invalid', 'state': 'resolved'}], [])
        self.assertIsNone(result['latest_recorded_lifecycle'])
