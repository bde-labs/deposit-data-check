"""Offline command line interface."""
import argparse
import json
import re
import sys
from .checker import check_entries

FOOTER = 'not verified offline: BLS signature, registry state, withdrawal address ownership'


def reject_constant(value):
    raise ValueError(f'invalid JSON constant {value}')


def reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate JSON key {key!r}')
        result[key] = value
    return result


def safe(value):
    def escape(match):
        codepoint = ord(match.group())
        return f'\\x{codepoint:02x}' if codepoint <= 0x7f else f'\\u{codepoint:04x}'
    return re.sub(r'[\x00-\x1f\x7f\ud800-\udfff]', escape, str(value))


def main(argv=None):
    parser = argparse.ArgumentParser(description='Check synthetic deposit data offline.', epilog='A top-up deposit to an existing validator needs no valid signature. This offline tool cannot know beacon-chain registry state and does not verify BLS signatures.', allow_abbrev=False)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--signing-roots', action='store_true')
    parser.add_argument('files', nargs='+', metavar='FILE.json')
    args = parser.parse_args(argv)
    loaded = []
    for path in args.files:
        try:
            with open(path, 'rb') as stream:
                data = stream.read().decode('utf-8')
            if data.startswith('\ufeff'):
                raise ValueError('UTF-8 BOM is not allowed')
            entries = json.loads(data, parse_constant=reject_constant, object_pairs_hook=reject_duplicate_keys)
            if not isinstance(entries, list):
                raise ValueError('top-level JSON value must be an array')
            loaded.append((path, entries))
        except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
            print(f'{safe(path)}: {safe(exc)}', file=sys.stderr)
            return 2
    results = []
    for path, entries in loaded:
        findings, signing = check_entries(entries)
        summary = dict(entries=len(entries), errors=sum(f['severity'] == 'error' for f in findings), warnings=sum(f['severity'] == 'warn' for f in findings), info=sum(f['severity'] == 'info' for f in findings))
        result = dict(file=path, entries=len(entries), findings=findings)
        if args.signing_roots:
            result['signing_roots'] = signing
        result['summary'] = summary
        results.append(result)
    if args.json:
        print(json.dumps(dict(files=results, footer=FOOTER), indent=2))
    else:
        for result in results:
            path = safe(result['file'])
            for f in result['findings']:
                print(f"{path}[{f['index']}] {f['check_id']} {f['severity']} {f['source']}: {safe(f['message'])}")
            if args.signing_roots:
                for root in result['signing_roots']:
                    value = f"domain={root['domain']} signing_root={root['signing_root']}" if root['domain'] is not None else 'unavailable'
                    print(f"{path}[{root['index']}] signing-root: {value}")
            s = result['summary']
            print(f"{path}: {s['entries']} entries, {s['errors']} errors, {s['warnings']} warnings, {s['info']} info")
        print(FOOTER)
    return int(any(r['summary']['errors'] for r in results))
