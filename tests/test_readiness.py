"""Executable reading examples and the optional human-readable verifier output."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools.evidence import verify_local_evidence
from tools.monitor import snapshot
from tools.verifier import load_manifest, parse_time, text_report


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / 'examples'
MIGRATION = EXAMPLES / 'pqc-migration-v3.json'
NOW = '2026-12-15T12:00:00Z'


def run_verifier(example, *options):
    return subprocess.run([sys.executable, '-m', 'tools.verifier', str(example), *options],
                          cwd=ROOT, text=True, capture_output=True, timeout=15)


class ReadinessTests(unittest.TestCase):
    def test_migration_example_keeps_drill_separate_from_tls_evidence(self):
        manifest = load_manifest(MIGRATION.read_bytes())
        schema = json.loads((ROOT / 'schema/crypto-agility-v3.schema.json').read_text())
        report = snapshot(manifest, schema, parse_time(NOW))
        findings = {(f['code'], f['ref']) for f in report['assessment']['findings']}
        self.assertIn(('fallback-risk', 'download'), findings)
        self.assertIn(('migration-blocked', 'server-identity'), findings)
        self.assertIn(('drill-not-recovered', 'server-identity'), findings)
        self.assertEqual(report['measurements'], [])
        self.assertEqual(report['pairs'][0]['assessment']['status'], 'unknown')
        self.assertEqual(manifest['observations'], [])
        auth = next(item for item in manifest['migration'] if item['usage'] == 'authentication')
        self.assertEqual(auth['status'], 'blocked')
        self.assertEqual(auth['drill']['evidenceId'], 'staging-drill')
        self.assertEqual(verify_local_evidence(manifest, EXAMPLES),
                         [{'id': 'staging-drill', 'status': 'digest-valid'}])

    def test_text_and_json_report_the_same_review_outcome(self):
        default = run_verifier(MIGRATION, '--now', NOW)
        self.assertEqual(default.returncode, 1)
        self.assertEqual(json.loads(default.stdout)['status'], 'blocked')
        text = run_verifier(MIGRATION, '--now', NOW, '--format', 'text')
        self.assertEqual(text.returncode, default.returncode)
        self.assertLess(text.stdout.index('blocked  authentication'), text.stdout.index('in-progress  key-establishment'))
        self.assertIn('recovery not reached in 30 min', text.stdout)
        self.assertIn('Proposed next step', text.stdout)
        for phrase in ('blocked', 'fallback-risk  "download"', 'blocked  authentication',
                       'replacement certificate chain', 'staging-drill', '"ECDSA"  for ["updater"]',
                       'key exchange fallback deny-classical', 'do not verify'):
            self.assertIn(phrase, text.stdout)

    def test_text_handles_invalid_input_before_parsing_or_after_validation(self):
        for path in (EXAMPLES / 'missing.json', ROOT / 'tests/fixtures/qscan-0.5.0.json'):
            with self.subTest(path=path):
                result = run_verifier(path, '--format', 'text')
                self.assertEqual(result.returncode, 2)
                self.assertIn('invalid', result.stdout)
                self.assertIn('unsupported-version' if path.is_file() else 'input', result.stdout)
                self.assertNotIn('Declared profiles', result.stdout)

    def test_deny_classical_cannot_hide_a_blocked_migration(self):
        manifest = load_manifest((EXAMPLES / 'crypto-agility-v3.json').read_bytes())
        for profile in manifest['profiles']:
            profile['fallback'] = 'deny-classical'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'manifest.json'
            path.write_text(json.dumps(manifest))
            result = run_verifier(path, '--now', '2026-10-12T00:00:00Z', '--format', 'text')
        self.assertEqual(result.returncode, 1)
        self.assertIn('fallback-conflict', result.stdout)
        self.assertIn('migration-blocked', result.stdout)
        self.assertIn('unverified', result.stdout)
        self.assertIn('declared  "TLS hybrid key establishment"  supported', result.stdout)
        self.assertIn('blocked  authentication', result.stdout)

    def test_text_escapes_untrusted_values_and_labels_empty_inventories(self):
        manifest = load_manifest((EXAMPLES / 'minimal-v3.json').read_bytes())
        manifest['profiles'][0]['id'] = 'sample\n\x1b[2J'
        report = text_report(manifest, {'status': 'no-findings', 'findings': []})
        self.assertIn(r'sample\n\u001b[2J', report)
        self.assertIn('Key exchange unspecified', report)
        self.assertNotIn('\x1b', report)
