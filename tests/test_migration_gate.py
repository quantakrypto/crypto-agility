"""End-to-end decisions for the staging migration, without contacting a service."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools.verifier import assess, load_manifest, parse_time


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / 'examples'
NOW = '2026-12-15T12:00:00Z'


class MigrationGateTests(unittest.TestCase):
    def setUp(self):
        self.manifest = load_manifest((EXAMPLES / 'pqc-migration-v3.json').read_bytes())
        self.schema = json.loads((ROOT / 'schema/crypto-agility-v3.schema.json').read_text())
        self.auth = next(m for m in self.manifest['migration'] if m['usage'] == 'authentication')
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name).resolve()

    def evaluate(self, **options):
        return assess(self.manifest, self.schema, parse_time(NOW), **options)

    def cli(self, *args, exit_code=1):
        path = self.directory / 'manifest.json'
        path.write_text(json.dumps(self.manifest))
        result = subprocess.run(
            [sys.executable, '-m', 'tools.verifier', str(path), '--format', 'json', '--now', NOW, *args],
            cwd=ROOT, text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, exit_code, result.stderr or result.stdout)
        return json.loads(result.stdout)

    def assert_finding(self, result, code, ref=None):
        matches = [item for item in result['findings']
                   if item['code'] == code and (ref is None or item['ref'] == ref)]
        self.assertTrue(matches, (code, ref, result))
        self.assertTrue(matches[0]['ref'])
        self.assertTrue(matches[0]['action'].strip())

    def require_hybrid(self):
        for profile in self.manifest['profiles']:
            profile.update(fallback='deny-classical', keyEstablishment=['X25519MLKEM768'])

    def clear_plans(self):
        self.manifest.update(migration=[], evidence=[])
        for profile in self.manifest['profiles']:
            profile.pop('constraints', None)

    def record_deployment(self):
        self.require_hybrid()
        self.clear_plans()
        for key in ('drill', 'blockers', 'nextAction'):
            self.auth.pop(key)
        self.auth.update(status='deployed', evidenceIds=['receipt'])
        self.manifest['migration'] = [self.auth]
        data = b'Synthetic staging receipt\n'
        (self.directory / 'receipt.txt').write_bytes(data)
        self.manifest['evidence'] = [{
            'id': 'receipt', 'purpose': 'deployment', 'migrationId': self.auth['id'],
            'subjectId': self.manifest['subject']['id'], 'uri': 'file:receipt.txt',
            'mediaType': 'text/plain',
            'digest': {'algorithm': 'sha-256', 'value': hashlib.sha256(data).hexdigest()},
        }]

    def test_fixing_transport_alone_cannot_clear_a_blocked_certificate_change(self):
        self.require_hybrid()
        report = self.evaluate()
        self.assertEqual(report['status'], 'blocked')
        self.assert_finding(report, 'migration-blocked', self.auth['id'])
        self.assert_finding(report, 'drill-not-recovered', self.auth['id'])
        self.assertEqual(self.cli()['status'], 'blocked')

    def test_open_migration_deadline_is_checked_against_the_assessment_clock(self):
        plan = next(m for m in self.manifest['migration'] if m['usage'] == 'key-establishment')
        plan['deadline'] = '2026-12-15T12:00:01Z'
        self.assertNotIn('migration-overdue', [item['code'] for item in self.evaluate()['findings']])
        plan['deadline'] = '2026-12-15T11:59:59Z'
        self.assert_finding(self.evaluate(), 'migration-overdue', plan['id'])

    def test_a_matching_drill_digest_cannot_substantiate_deployment(self):
        self.require_hybrid()
        evidence_id = self.auth.pop('drill')['evidenceId']
        self.auth.pop('blockers')
        self.auth.pop('nextAction')
        self.auth.update(status='deployed', evidenceIds=[evidence_id])
        result = self.cli('--evidence-root', str(EXAMPLES))
        self.assertEqual(result['status'], 'blocked')
        self.assert_finding(result, 'evidence-purpose-mismatch', evidence_id)
        self.assertIn({'id': evidence_id, 'status': 'digest-valid'}, result['evidence'])

    def test_drill_must_belong_to_this_migration_even_on_the_same_subject(self):
        other = next(m for m in self.manifest['migration'] if m['usage'] == 'signature')
        drill_id = self.auth['drill']['evidenceId']
        record = next(item for item in self.manifest['evidence'] if item['id'] == drill_id)
        record['migrationId'] = other['id']
        self.assert_finding(self.evaluate(), 'evidence-purpose-mismatch', drill_id)

    def test_only_a_recovered_drill_has_a_recovery_duration(self):
        self.auth['drill'].update(startedAt='2026-12-15T10:00:30Z', endedAt='2026-12-15T10:02:05Z')
        for outcome, duration in [('not-reached', None), ('recovered', 95)]:
            with self.subTest(outcome=outcome):
                self.auth['drill']['outcome'] = outcome
                report = self.evaluate()
                drill = next(m['drill'] for m in report['migration'] if m['id'] == self.auth['id'])
                self.assertEqual(drill['windowSeconds'], 95)
                self.assertEqual(drill['recoverySeconds'], duration)
                unrecovered = any(f['code'] == 'drill-not-recovered' for f in report['findings'])
                self.assertEqual(unrecovered, outcome == 'not-reached')

    def test_drill_must_end_after_start_and_by_publication(self):
        drill = self.auth['drill']
        for end in ('2026-12-15T09:59:59Z', drill['startedAt'], '2026-12-15T11:00:01Z',
                    '2026-12-15T12:00:01Z'):
            with self.subTest(end=end):
                drill['endedAt'] = end
                report = self.evaluate()
                self.assertEqual(report['status'], 'invalid')
                self.assert_finding(report, 'invalid-drill-time', self.auth['id'])

    def test_conflicting_observations_are_scoped_to_one_profile(self):
        self.require_hybrid()
        self.clear_plans()
        claim = {'method': 'declared', 'observedAt': self.manifest['generatedAt'],
                 'capability': 'alternate certificate chain'}
        self.manifest['observations'] = [
            dict(claim, id='first', profileId='updater', value='unsupported'),
            dict(claim, id='second', profileId='download', value='supported'),
        ]
        self.assertEqual(self.evaluate()['status'], 'no-findings')
        self.manifest['observations'][1]['profileId'] = 'updater'
        conflict = self.evaluate()
        self.assertEqual(conflict['status'], 'needs-review')
        self.assert_finding(conflict, 'conflicting-observations', 'second')

    def test_deny_classical_does_not_fill_in_missing_inventory(self):
        self.require_hybrid()
        self.clear_plans()
        profile = self.manifest['profiles'][0]
        for field in ('authentication', 'keyEstablishment'):
            with self.subTest(field=field):
                original, profile[field] = profile[field], []
                result = self.evaluate()
                self.assertEqual(result['status'], 'needs-review')
                self.assert_finding(result, 'inventory-incomplete', profile['id'])
                profile[field] = original

    def test_deployment_receipt_cannot_clear_an_outstanding_blocker(self):
        self.record_deployment()
        self.auth['blockers'] = ['A legacy client still rejects the chain']
        report = self.evaluate(evidence_root=self.directory)
        self.assertEqual(report['status'], 'blocked')
        self.assert_finding(report, 'migration-blocked', self.auth['id'])

    def test_only_the_matching_stage_supports_a_deployment_claim(self):
        self.record_deployment()
        clean = self.evaluate(evidence_root=self.directory)
        self.assertEqual(clean['status'], 'no-findings')
        self.assertEqual(clean['assurance'], 'unverified')
        self.assertEqual(clean['evidence'], [{'id': 'receipt', 'status': 'digest-valid'}])
        self.manifest['evidence'][0]['purpose'] = 'validation'
        wrong_stage = self.evaluate(evidence_root=self.directory)
        self.assertEqual(wrong_stage['status'], 'blocked')
        self.assert_finding(wrong_stage, 'unsubstantiated-deployment', self.auth['id'])
        self.auth['status'] = 'validated'
        validated = self.evaluate(evidence_root=self.directory)
        self.assertEqual(validated['status'], 'needs-review')
        self.assert_finding(validated, 'migration-open', self.auth['id'])

    def test_evidence_root_checks_exact_bytes_and_preserves_failed_drill(self):
        report_file = self.directory / 'staging-drill.txt'
        original = (EXAMPLES / report_file.name).read_bytes()
        report_file.write_bytes(original)
        result = self.cli('--evidence-root', str(self.directory))
        self.assert_finding(result, 'drill-not-recovered', self.auth['id'])
        self.assertIn({'id': self.auth['drill']['evidenceId'], 'status': 'digest-valid'}, result['evidence'])
        report_file.write_bytes(original + b' ')
        tampered = self.cli('--evidence-root', str(self.directory))
        self.assertEqual(tampered['status'], 'blocked')
        self.assert_finding(tampered, 'evidence-digest-mismatch', self.auth['drill']['evidenceId'])

    def test_subject_is_supplied_independently_and_no_findings_still_means_unverified(self):
        self.require_hybrid()
        self.clear_plans()
        clean = self.cli('--subject', self.manifest['subject']['id'], exit_code=0)
        self.assertEqual(clean['status'], 'no-findings')
        self.assertEqual(clean['assurance'], 'unverified')
        self.assertEqual(clean['findings'], [])
        mismatch = self.cli('--subject', 'https://unrelated.example.org', exit_code=2)
        self.assertEqual(mismatch['status'], 'invalid')
        self.assert_finding(mismatch, 'subject-mismatch')

    def test_classical_fallback_alone_requires_review(self):
        self.clear_plans()
        self.assertEqual(self.cli()['status'], 'needs-review')

    def test_previous_version_is_invalid_input_instead_of_a_review_decision(self):
        self.manifest['version'] = 2
        self.assertEqual(self.cli(exit_code=2)['status'], 'invalid')
