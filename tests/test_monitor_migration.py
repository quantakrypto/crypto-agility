"""Migration decisions, alert safety and recovery through the local monitor."""
from contextlib import redirect_stdout
import datetime as dt
from functools import partial
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools import monitor
from tools.state import acknowledge_alerts, compare, update_state
from tools.verifier import FINDING_ACTIONS, SCHEMA_PATH, load_manifest, parse_time


EXAMPLE = Path(__file__).resolve().parents[1] / 'examples/pqc-migration-v3.json'
NOW = parse_time('2026-12-15T12:00:00Z')


class MigrationMonitorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name) / 'state.json'
        self.schema = json.loads(SCHEMA_PATH.read_bytes())
        self.manifest = load_manifest(EXAMPLE.read_bytes())
        self.auth = next(x for x in self.manifest['migration'] if x['id'] == 'server-identity')

    def check(self):
        return monitor.run_once(None, self.schema, self.state, NOW,
                                input_bytes={'manifest': json.dumps(self.manifest).encode()})

    def test_blocker_alert_uses_local_action_and_resolves_on_recovery(self):
        self.auth['nextAction'] = 'Untrusted publisher instruction'
        blocked = self.check()
        self.assertEqual(blocked['assessment']['status'], 'blocked')
        alerts = blocked['changes']['alerts']
        self.assertNotIn(self.auth['nextAction'], json.dumps(alerts))
        blocker = next(a for a in alerts if a.get('code') == 'migration-blocked')
        self.assertEqual(blocker['ref'], self.auth['id'])
        self.assertEqual(blocker['action'], FINDING_ACTIONS['migration-blocked'])
        self.assertEqual(self.check()['changes']['alerts'], alerts)
        acknowledge_alerts(self.state, [a['deliveryId'] for a in alerts])
        self.assertEqual(self.check()['changes']['alerts'], [])

        self.auth['status'] = 'in-progress'
        for key in ('drill', 'blockers', 'nextAction'):
            del self.auth[key]
        self.manifest['evidence'] = []
        resumed = self.check()
        self.assertEqual(resumed['assessment']['status'], 'needs-review')
        for code in ('migration-blocked', 'drill-not-recovered'):
            self.assertIn({'code': code, 'ref': self.auth['id']}, resumed['changes']['resolved'])

    def test_unknown_finding_action_never_becomes_an_alert_instruction(self):
        finding = {'code': 'external', 'ref': 'server-identity', 'action': 'Publisher instruction'}
        alerts = compare({}, {'assessment': {'findings': [finding]}})['alerts']
        self.assertNotIn(finding['action'], json.dumps(alerts))

    def test_local_monitor_honors_the_independently_supplied_subject(self):
        report = monitor.run_once(EXAMPLE, self.schema, now=NOW, expected_subject='https://other.example')
        self.assertEqual(report['assessment']['status'], 'invalid')
        self.assertIn('subject-mismatch', {f['code'] for f in report['assessment']['findings']})
        self.assertFalse(report['pairs'])

    def test_expired_manifest_retains_the_previous_blocker_and_baseline(self):
        prior = self.check()
        self.manifest['expiresAt'] = '2026-12-15T12:00:00Z'
        invalid = self.check()
        self.assertEqual(invalid['assessment']['status'], 'invalid')
        self.assertEqual(invalid['changes']['resolved'], [])
        self.assertEqual(invalid['changes']['alerts'][0]['type'], 'monitor-failure')
        with self.assertRaises(ValueError):
            update_state(self.state, invalid)
        saved = json.loads(self.state.read_bytes())
        self.assertEqual(saved['assessment'], prior['assessment'])
        self.assertEqual(saved['assessment']['status'], 'blocked')
        self.assertTrue(all(alert in saved['pendingAlerts'] for alert in prior['changes']['alerts']))

    def test_measurement_rejection_and_expiry_cannot_lower_blocked_status(self):
        data = {'manifest': json.dumps(self.manifest).encode(), 'token': b'invalid',
                'trust': b'{}', 'transcript': b'fixture'}
        check = partial(monitor.run_once, None, self.schema, input_bytes=data,
                        evidence={'audience': 'monitor', 'replay_store': monitor.ReplayStore(self.state)},
                        measurement_cache={})
        rejected = check(now=NOW)
        self.assertEqual(rejected['assessment']['status'], 'blocked')
        self.assertIn('measurement-rejected', [f['code'] for f in rejected['assessment']['findings']])

        accepted = {'accepted': True, 'issuerAuthenticated': True, 'issuer': 'fixture',
                    'subject': self.manifest['subject']['id'], 'observedAt': NOW.isoformat(),
                    'expiresAt': NOW.timestamp() + 60, 'validUntil': NOW.timestamp() + 30,
                    'observation': {'hybridKexObserved': True, 'negotiatedGroup': 'X25519MLKEM768'}}
        with patch.object(monitor, 'ingest_measurement', return_value=accepted) as ingest:
            self.assertEqual(check(now=NOW)['assessment']['status'], 'blocked')
            stale = check(now=NOW + dt.timedelta(seconds=30))
            ingest.assert_called_once()
        self.assertEqual(stale['assessment']['status'], 'blocked')
        self.assertIn('measurement-expired', [f['code'] for f in stale['assessment']['findings']])

    def test_monitor_cli_exit_codes_for_all_decisions(self):
        path = self.state.with_name('manifest.json')
        def run(status, code):
            path.write_text(json.dumps(self.manifest))
            with patch.object(sys, 'argv', ['monitor', str(path)]), redirect_stdout(io.StringIO()) as out, \
                    patch.object(monitor, 'run_once', partial(monitor.run_once, now=NOW)):
                self.assertEqual(monitor.main(), code)
            self.assertEqual(json.loads(out.getvalue())['assessment']['status'], status)

        run('blocked', 1)
        self.manifest.update(migration=[], evidence=[])
        run('needs-review', 1)
        for profile in self.manifest['profiles']:
            profile.pop('constraints', None)
            profile.update(keyEstablishment=['X25519MLKEM768'], fallback='deny-classical')
        run('no-findings', 0)
        self.manifest['version'] = 2
        run('invalid', 2)
