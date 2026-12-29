#!/usr/bin/env python3
"""Bounded offline structural/semantic assessment, never a trust assertion."""
import argparse
import datetime as dt
import ipaddress
from itertools import islice
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from jsonschema import Draft202012Validator, FormatChecker

if __package__:
    from .evidence import verify_local_evidence
    from .openssl_observation import CLASSICAL_GROUPS, HYBRID_GROUPS
else:
    from evidence import verify_local_evidence
    from openssl_observation import CLASSICAL_GROUPS, HYBRID_GROUPS

MAX_BYTES = 1048576
UTC_TIME = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:[0-5]\d(?:\.\d{1,6})?Z$')


def parse_time(value):
    if not isinstance(value, str) or not UTC_TIME.fullmatch(value):
        raise ValueError('UTC RFC3339 timestamp required (no leap seconds)')
    return dt.datetime.fromisoformat(value.replace('Z', '+00:00'))


def load_manifest(data):
    """Reject duplicate keys, non-JSON numbers, excess bytes/depth before validation."""
    if isinstance(data, bytes):
        if len(data) > MAX_BYTES:
            raise ValueError('manifest too large')
        data = data.decode('utf-8')
    if not isinstance(data, str) or len(data.encode('utf-8')) > MAX_BYTES:
        raise ValueError('manifest too large or invalid')
    # Enforce nesting limit before json.loads consumes stack/memory.
    depth = 0
    quoted = escaped = False
    for char in data:
        if quoted:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in '[{':
            depth += 1
            if depth > 16:
                raise ValueError('manifest nesting exceeds 16')
        elif char in ']}':
            depth -= 1
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError('duplicate JSON member')
            value[key] = item
        return value
    def invalid_number(_):
        raise ValueError('non-JSON number')
    return json.loads(data, object_pairs_hook=pairs, parse_constant=invalid_number)


SCHEMA_PATH = Path(__file__).resolve().parents[1] / 'schema/crypto-agility-v3.schema.json'
EXIT_CODES = {'invalid': 2, 'blocked': 1, 'needs-review': 1, 'no-findings': 0}
FINDING_ACTIONS = {
    'input': 'Check the input file and timestamp.',
    'schema': 'Correct the indicated field using the bundled v3 schema.',
    'unsupported-version': 'Generate a new v3 manifest with scoped plans and evidence.',
    'subject-mismatch': 'Check the configured subject against the manifest and evidence.',
    'invalid-origin': 'Use a canonical HTTPS origin with a DNS hostname and no path or port.',
    'future-manifest': 'Check the publisher clock and generation time.',
    'expired': 'Obtain a fresh manifest with a valid expiry.',
    'duplicate-id': 'Give each record a unique ID within its collection.',
    'missing-evidence': 'Restore the referenced evidence record or correct its ID.',
    'missing-profile': 'Identify the affected endpoint in profiles.',
    'missing-migration': 'Bind this evidence to an existing migration.',
    'future-observation': 'Check the observation clock and manifest generation time.',
    'stale-observation': 'Collect fresh evidence for this capability.',
    'unsubstantiated-observation': 'Reference a measurement for the observed capability.',
    'conflicting-observations': 'Resolve conflicting results for the same profile and capability.',
    'inventory-incomplete': 'Inventory key exchange and authentication for this endpoint.',
    'profile-constrained': 'Test the listed constraints on a representative endpoint.',
    'fallback-risk': 'Check whether this endpoint accepts classical-only key exchange.',
    'fallback-conflict': 'Resolve the classical-only TLS inventory and deny-classical policy.',
    'unclassified-group': 'Review the TLS group names before relying on the fallback policy.',
    'migration-blocked': 'Resolve the recorded blocker and repeat the affected checks.',
    'migration-open': 'Complete the planned change and collect deployment evidence.',
    'migration-overdue': 'Review the missed deployment deadline with the service owner.',
    'unsubstantiated-deployment': 'Supply evidence for the exact migration and claimed stage.',
    'drill-not-recovered': 'Restore all affected functions in staging and repeat the drill.',
    'invalid-drill-time': 'Check that the drill finished after it started and before publication.',
    'evidence-purpose-mismatch': 'Use evidence collected for this purpose and migration.',
    'evidence-unchecked': 'Check original evidence bytes against the digest and review provenance.',
    'evidence-unavailable': 'Provide the original file under the approved evidence directory.',
    'evidence-rejected': 'Review the local evidence path, size and file type.',
    'evidence-digest-mismatch': 'Obtain the original bytes and investigate the digest mismatch.',
    'expired-exception': 'Review the expired exception under local policy.',
    'unowned-exception': 'Identify the responsible owner before considering the exception.',
}
INVALID = {'input', 'schema', 'unsupported-version', 'subject-mismatch', 'invalid-origin', 'expired', 'future-manifest', 'duplicate-id',
           'missing-evidence', 'missing-profile', 'missing-migration', 'invalid-drill-time'}
BLOCKING = {'migration-blocked', 'migration-overdue', 'drill-not-recovered', 'fallback-conflict',
            'evidence-purpose-mismatch', 'unsubstantiated-deployment', 'evidence-digest-mismatch',
            'evidence-rejected'}
LIMITS = 'Offline checks do not verify signatures, live negotiation, evidence truth or deployment.'


def canonical_origin(value, *, local=False):
    """Allow nondefault ports and IPv6 only for explicitly configured local bundles."""
    if not isinstance(value, str) or not value.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise ValueError('invalid canonical HTTPS origin')
    parts = urlsplit(value)
    if (parts.scheme != 'https' or not parts.hostname or parts.username is not None or parts.password is not None
            or parts.path or parts.query or parts.fragment or '?' in value or '#' in value):
        raise ValueError('canonical HTTPS origin required')
    if not local and (':' in parts.hostname or parts.port is not None):
        raise ValueError('discovery requires a DNS origin on the default HTTPS port')
    host = parts.hostname
    if ':' in host:
        host = '[' + ipaddress.IPv6Address(host).compressed + ']'
    elif (len(host) > 253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                                 for label in host.split('.')) or (not local and host.split('.')[-1].isdigit())):
        raise ValueError('invalid origin hostname')
    port = parts.port
    if port == 0:
        raise ValueError('invalid origin port')
    canonical = 'https://' + host + (':' + str(port) if port not in (None, 443) else '')
    if value != canonical:
        raise ValueError('canonical HTTPS origin required')
    return value


def _finding(code, ref, **details):
    return {'code': code, 'ref': ref, 'action': FINDING_ACTIONS[code], **details}


def _report(findings, **details):
    codes = {item['code'] for item in findings}
    if codes & INVALID:
        status = 'invalid'
    elif codes & BLOCKING:
        status = 'blocked'
    else:
        status = 'needs-review' if codes else 'no-findings'
    findings.sort(key=lambda f: 0 if f['code'] in INVALID else 1 if f['code'] in BLOCKING else 2)
    return {'status': status, 'assurance': 'unverified', 'findings': findings,
            'limitations': LIMITS, **details}


def _check_plans(plans, profiles, evidence, now, generated, add):
    summaries = []
    for item in plans:
        mid, status = item['id'], item['status']
        summary = {k: item[k] for k in ('id', 'usage', 'status', 'profileIds', 'algorithm',
                                        'target', 'deadline', 'blockers', 'nextAction', 'evidenceIds') if k in item}
        summaries.append(summary)
        for ref in item['profileIds']:
            if ref not in profiles:
                add('missing-profile', ref)
        if status == 'blocked' or item.get('blockers'):
            add('migration-blocked', mid)
        elif status != 'deployed':
            add('migration-open', mid)
        if status != 'deployed' and 'deadline' in item and parse_time(item['deadline']) <= now:
            add('migration-overdue', mid)

        required = {'deployed': 'deployment', 'validated': 'validation'}.get(status)
        substantiated = False
        for ref in item.get('evidenceIds', []):
            record = evidence.get(ref)
            if record is None:
                add('missing-evidence', ref)
            elif record.get('migrationId') != mid or record['purpose'] not in ('validation', 'deployment'):
                add('evidence-purpose-mismatch', ref)
            elif record['purpose'] == required:
                substantiated = True
        if required and not substantiated:
            add('unsubstantiated-deployment', mid)

        drill = item.get('drill')
        if drill:
            start, end = parse_time(drill['startedAt']), parse_time(drill['endedAt'])
            if not start < end <= generated:
                add('invalid-drill-time', mid)
            else:
                seconds = (end - start).total_seconds()
                recovered = drill['outcome'] == 'recovered'
                summary['drill'] = {**drill, 'windowSeconds': seconds,
                                    'recoverySeconds': seconds if recovered else None}
                if not recovered:
                    add('drill-not-recovered', mid)
            ref = drill['evidenceId']
            if ref not in evidence:
                add('missing-evidence', ref)
            elif evidence[ref]['purpose'] != 'drill' or evidence[ref].get('migrationId') != mid:
                add('evidence-purpose-mismatch', ref)
    return summaries


def assess(m, schema, now=None, max_observation_age=86400, expected_subject=None, *, evidence_root=None, local_origin=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None or not 0 < max_observation_age <= 31536000:
        raise ValueError('invalid local time or observation freshness policy')
    if isinstance(m, dict) and 'version' in m and (type(m['version']) is not int or m['version'] != 3):
        return _report([_finding('unsupported-version', 'version')])
    checker = FormatChecker()

    @checker.checks('date-time', raises=(ValueError, TypeError))
    def calendar_timestamp(value):
        if isinstance(value, str):
            parse_time(value)
        return True

    errors = Draft202012Validator(schema, format_checker=checker).iter_errors(m)
    issues = [_finding('schema', error.json_path, message=error.message[:512])
              for error in islice(errors, 100)]
    if issues:
        return _report(issues)

    findings = {}
    def add(code, ref):
        findings[code, ref] = _finding(code, ref)

    subject = m['subject']['id']
    if any(ref is not None and subject != ref for ref in (expected_subject, local_origin)):
        add('subject-mismatch', 'manifest')
    if m['subject']['kind'] == 'origin':
        try:
            canonical_origin(subject, local=subject == local_origin)
        except ValueError:
            add('invalid-origin', 'manifest')
    generated = parse_time(m['generatedAt'])
    expires = parse_time(m['expiresAt'])
    skew = dt.timedelta(minutes=5)
    if generated - now > skew:
        add('future-manifest', 'manifest')
    if expires <= now or expires <= generated:
        add('expired', 'manifest')
    collections = {}
    for group in ('observations', 'migration', 'profiles', 'evidence', 'policies'):
        items = m.get(group, [])
        collections[group] = {item['id']: item for item in items}
        if len(items) != len(collections[group]):
            add('duplicate-id', group)
    evidence, profiles = collections['evidence'], collections['profiles']
    for ev in evidence.values():
        if ev['subjectId'] != subject:
            add('subject-mismatch', ev['id'])
        if 'migrationId' in ev and ev['migrationId'] not in collections['migration']:
            add('missing-migration', ev['id'])

    plans = _check_plans(m['migration'], profiles, evidence, now, generated, add)
    by_scope = {}
    for claim in m['observations']:
        profile = claim.get('profileId')
        if profile is not None and profile not in profiles:
            add('missing-profile', profile)
        if claim['method'] == 'observed' and not claim.get('evidenceIds'):
            add('unsubstantiated-observation', claim['id'])
        observed = parse_time(claim['observedAt'])
        if observed - min(generated, now) > skew:
            add('future-observation', claim['id'])
        if (now - observed).total_seconds() > max_observation_age:
            add('stale-observation', claim['id'])
        scope = (profile, claim['capability'])
        values = by_scope.setdefault(scope, set())
        values.add(claim['value'])
        if {'supported', 'unsupported'} <= values:
            add('conflicting-observations', claim['id'])
        for ref in claim.get('evidenceIds', []):
            if ref not in evidence:
                add('missing-evidence', ref)
            elif claim['method'] == 'observed' and evidence[ref]['purpose'] != 'observation':
                add('evidence-purpose-mismatch', ref)

    for p in m['profiles']:
        if not p['keyEstablishment'] or not p['authentication']:
            add('inventory-incomplete', p['id'])
        if p.get('constraints'):
            add('profile-constrained', p['id'])
        if p['fallback'] != 'deny-classical':
            add('fallback-risk', p['id'])
        elif p['protocol'] == 'TLS 1.3' and p['keyEstablishment']:
            groups = set(p['keyEstablishment'])
            if groups <= CLASSICAL_GROUPS:
                add('fallback-conflict', p['id'])
            elif not groups & HYBRID_GROUPS:
                add('unclassified-group', p['id'])
        for ref in p.get('evidenceIds', []):
            if ref not in evidence:
                add('missing-evidence', ref)
            elif evidence[ref]['purpose'] not in ('inventory', 'observation'):
                add('evidence-purpose-mismatch', ref)
    for exception in m.get('exceptions', []):
        if parse_time(exception['expiresAt']) <= now:
            add('expired-exception', exception['findingId'])
        if not exception.get('owner'):
            add('unowned-exception', exception['findingId'])

    # Never open files for an invalid, unbound or expired declaration.
    if any(code in INVALID for code, _ in findings):
        return _report(list(findings.values()))
    if evidence_root is None:
        checks = [{'id': ref, 'status': 'unchecked'} for ref in evidence]
    else:
        checks = verify_local_evidence(m, evidence_root)
    for check in checks:
        if check['status'] != 'digest-valid':
            add('evidence-' + check['status'], check['id'])
    return _report(list(findings.values()), subject=m['subject'], migration=plans, evidence=checks)


def text_report(manifest, result):
    """Lead with blocked work. Quote arbitrary publisher text before terminal display."""
    quote = json.dumps
    lines = [f"Offline assessment  {result['status']}   |   Assurance  unverified"]
    if result['status'] == 'invalid':
        for item in result['findings']:
            if item['code'] not in INVALID:
                continue
            lines.append(f"  {item['code']}  {quote(item['ref'])}")
            if 'message' in item:
                lines.append('    ' + quote(item['message']))
            lines.append('    ' + item['action'])
        return '\n'.join(lines)

    subject = manifest['subject']
    scope = f"{subject['kind']} {quote(subject['id'])}"
    if 'environment' in subject:
        scope += ' in ' + quote(subject['environment'])
    lines.append(scope)

    findings = {}
    for item in result['findings']:
        findings.setdefault(item['code'], []).append(item['ref'])
    if result.get('migration'):
        lines.extend(['', 'Declared migration plans'])
        urgent = {f['ref'] for f in result['findings'] if f['code'] in BLOCKING}
        for item in sorted(result['migration'], key=lambda p: p['id'] not in urgent):
            deadline = '  by ' + item['deadline'] if 'deadline' in item else ''
            lines.append(f"  {item['status']}  {item['usage']}  {quote(item['id'])}{deadline}")
            algorithm = quote(item['algorithm']) if 'algorithm' in item else 'unspecified'
            lines.append(f"    {algorithm}  for {quote(item['profileIds'])}  →  {quote(item['target'])}")
            for blocker in item.get('blockers', []):
                lines.append(f"    Blocker  {quote(blocker)}")
            if 'drill' in item:
                drill = item['drill']
                seconds = drill['windowSeconds']
                duration = f'{seconds / 60:g} min' if seconds % 60 == 0 else f'{seconds:g} s'
                outcome = (f"recovered in {duration}" if drill['outcome'] == 'recovered'
                           else f"recovery not reached in {duration}")
                lines.append(f"    Drill    {outcome}  {quote(drill['evidenceId'])}")
            if 'nextAction' in item:
                lines.append(f"    Proposed next step  {quote(item['nextAction'])}")

    if findings:
        lines.extend(['', 'Findings'])
        for code, refs in findings.items():
            lines.append(f"  {code}  " + ', '.join(map(quote, refs)))
            if code not in {'migration-open', 'migration-blocked', 'drill-not-recovered'}:
                lines.append('    ' + FINDING_ACTIONS[code])
    for check in result.get('evidence', []):
        lines.append(f"  Evidence  {quote(check['id'])}  {check['status']}")

    lines.extend(['', 'Declared profiles'])
    for profile in manifest['profiles']:
        lines.append(f"  {quote(profile['id'])}  {profile['endpointRole']}  "
                     f"{quote(profile['protocol'])}  key exchange fallback {profile['fallback']}")
        kex = quote(profile['keyEstablishment']) if profile['keyEstablishment'] else 'unspecified'
        auth = quote(profile['authentication']) if profile['authentication'] else 'unspecified'
        lines.append(f"    Key exchange {kex}  |  Authentication {auth}")
        for constraint in profile.get('constraints', []):
            lines.append(f"    Constraint  {quote(constraint)}")
    if manifest['observations']:
        lines.extend(['', 'Reported observations'])
        for claim in manifest['observations']:
            profile = '  for ' + quote(claim['profileId']) if 'profileId' in claim else ''
            lines.append(f"  {claim['method']}  {quote(claim['capability'])}  "
                         f"{claim['value']}  {claim['observedAt']}{profile}")
    lines.extend(['', LIMITS])
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
        epilog='Exit 0 for no findings, 1 for blocked or needs-review, 2 for invalid input.')
    parser.add_argument('manifest', type=Path)
    parser.add_argument('--subject', help='Require this exact independently configured subject ID')
    parser.add_argument('--evidence-root', type=Path,
                        help='Check file digests inside this trusted directory only. No network access.')
    parser.add_argument('--now', help='Evaluate a historical example at a UTC timestamp ending in Z')
    parser.add_argument('--format', choices=('json', 'text'), default='json',
                        help='Use text for a readable assessment with declared profiles and plans')
    args = parser.parse_args()
    manifest = None
    try:
        with args.manifest.open('rb') as source:
            manifest = load_manifest(source.read(MAX_BYTES + 1))
        schema = json.loads(SCHEMA_PATH.read_bytes())
        result = assess(manifest, schema, parse_time(args.now) if args.now else None,
                        expected_subject=args.subject, evidence_root=args.evidence_root)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        result = _report([_finding('input', 'manifest', message=str(exc))])
    print(text_report(manifest, result) if args.format == 'text' else json.dumps(result, indent=2))
    return EXIT_CODES[result['status']]


if __name__ == '__main__':
    raise SystemExit(main())
