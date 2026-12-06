import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from deposit_data_check import cli, roots
from deposit_data_check.checker import check_entries, NETWORKS

with open('samples/valid.json', encoding='utf-8') as stream:
    BASE = json.load(stream)[0]


def entry(**changes):
    return dict(BASE, **changes)


def findings(value):
    return check_entries([value])[0]


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            status = cli.main(list(args))
        except SystemExit as exc:
            status = exc.code
    return status, out.getvalue(), err.getvalue()


class CheckerTests(unittest.TestCase):
    def test_roots_synthetic_vectors_and_contract_agreement(self):
        vectors = [(32000000000, 1, '8d96710760a68174b33fea43d8c90f2903742aaf78a6525c7dd314d329685ada', 'ca61d19f8aa30bb5094fc05f81104413d0b29cf701baa3e8f862bf4163b04de2'), (1000000000, 1, '314f36057cedf0a47704db67e5358b0e436638a9143c27eb3cf7c9aa072a7db6', 'fb654492813b79bcb425a73604fb8aa28c2c6feba4685a3c029e8356e66f634c'), (2048000000000, 1, '3b39d649011159770232d3f2110aacdeff6a53ec0a6edb06ea301184215d563e', '674a55cc1d819a7432322f45cd6631d00f24ddf0afe0ba76625e78a82b221229'), (32000000000, 2, '68a03a1695a2e86cd3be08c9af30e60d0e7021685c28a2cb28271415f4d9d26b', 'fa9c0eece1a3ef1dc7125868c90b212c29c8a0ae2fdfe9ae8a6352c9bc0c3fa8')]
        for amount, prefix, msg, data in vectors:
            pk, wc, sig = bytes.fromhex('11'*48), bytes([prefix])+bytes(11)+bytes.fromhex('22'*20), bytes.fromhex('33'*96)
            self.assertEqual(roots.deposit_message_root(pk, wc, amount).hex(), msg)
            self.assertEqual(roots.deposit_data_root_ssz(pk, wc, amount, sig).hex(), data)
            self.assertEqual(roots.deposit_data_root_contract(pk, wc, amount, sig).hex(), data)

    def test_signing_root_and_all_seven_network_domains(self):
        expected = {'mainnet':'f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a9', 'sepolia':'d3010778cd08ee514b08fe67b6c503b510987a4ce43f42306d97c67c', 'hoodi':'719103511efa4f1362ff2a50996cccf329cc84cb410c5e5c7d351d03', 'gnosis':'f925ddc5e2ae63752ccc93b8e3ecbc14259c1b3447464e8d4940230c', 'plataberget':'bef2469c3c0d0d50937c17bb14bc7da00b2e1e84092e29ad66e95a84', 'ephemery':'9167ef40e3575b9d6a63861034db868cbbc90a7616d6e56bdf0284b8', 'chiado':'0dcd4496472eed03785d00b1d8b52a3bc8a2818ba3929b39ba033c61'}
        for name, suffix in expected.items():
            self.assertEqual(roots.compute_deposit_domain(bytes.fromhex(NETWORKS[name])).hex(), '03000000'+suffix)
        domain = roots.compute_deposit_domain(bytes(4))
        for msg, result in [(BASE['deposit_message_root'], 'f703145ee0aa2028d47bbc81d3365371d9ccd7b1136123779ebc25e920f101db'), ('3b39d649011159770232d3f2110aacdeff6a53ec0a6edb06ea301184215d563e', 'c135884f7bcd7fdc7a41af9f616b844ff5416cf3f4b8e25caa1ce988e6817ebb')]:
            self.assertEqual(roots.compute_signing_root(bytes.fromhex(msg), domain).hex(), result)

    def test_tampering_signature_amount_and_swapped_roots(self):
        for value, expected in [(entry(signature='34'+BASE['signature'][2:]), [('contract', 'stated deposit_data_root')]), (entry(amount=31000000000), [('spec', 'stated deposit_message_root'), ('contract', 'stated deposit_data_root')]), (entry(deposit_data_root=BASE['deposit_message_root']), [('contract', 'stated deposit_data_root')])]:
            fs = [f for f in findings(value) if f['check_id'] == 'roots']
            self.assertEqual(len(fs), len(expected))
            for finding, (source, message) in zip(fs, expected):
                self.assertEqual(finding['severity'], 'error')
                self.assertEqual(finding['source'], source)
                self.assertIn(message, finding['message'])

    def test_implementation_disagreement_seam(self):
        fs, _ = check_entries([entry(deposit_data_root='00'*32)], contract_root_fn=lambda *args: bytes(32))
        messages = [f['message'] for f in fs]
        self.assertTrue(any('implementation disagreement' in m for m in messages))
        self.assertTrue(any('stated deposit_data_root' in m for m in messages))

    def test_shape_missing_fields_and_bad_hex_allowlist(self):
        self.assertEqual(len(findings({})), 9)
        for field, value in [('pubkey','11'*47), ('signature','33'*95), ('withdrawal_credentials','01'*31), ('fork_version','0x00000000'), ('fork_version','AA'*4), ('fork_version','00000000\n'), ('fork_version', 1), ('network_name',''), ('network_name',' mainnet'), ('network_name','x\x00y'), ('deposit_cli_version',' '), ('deposit_cli_version','a\n')]:
            self.assertTrue(any(f['check_id'] == 'shape' and f['severity'] == 'error' for f in findings(entry(**{field:value}))), (field, value))

    def test_shape_amount_types_and_bounds(self):
        for value in ['1', 1.0, True, False, -1]:
            fs = findings(entry(amount=value))
            self.assertTrue(any(f['check_id'] == 'shape' and f['severity'] == 'error' for f in fs))
            self.assertFalse(any(f['check_id'] == 'roots' for f in fs))
        for value in [0, 2**64]:
            fs = findings(entry(amount=value))
            self.assertEqual(sum(f['check_id'] == 'rules' and f['severity'] == 'error' for f in fs), 2)
            self.assertEqual(any(f['check_id'] == 'shape' and f['severity'] == 'error' for f in fs), value > 0)
            self.assertEqual(any(f['check_id'] == 'roots' for f in fs), value == 0)

    def test_network_fork_version_table_all_four_branches(self):
        for name, fork, severity in [('mainnet','00000000',None), ('mainnet','90000069','warn'), ('mainnet','deadbeef','warn'), ('customnet','00000000','info'), ('Mainnet','deadbeef','info'), ('','00000000',None), ('mainnet','bad',None)]:
            fs = [f for f in findings(entry(network_name=name, fork_version=fork)) if f['check_id'] == 'shape' and f['source'] == 'cli-policy']
            self.assertEqual([f['severity'] for f in fs], [severity] if severity else [])

    def test_rules_amount_thresholds_and_gnosis_equivalence(self):
        for amount, network, fork, errors in [(500000000,'mainnet','00000000',['contract','cli-policy']), (1000000000,'mainnet','00000000',[]), (1000000000,'gnosis','00000064',[]), (2048000000000,'mainnet','00000000',[]), (2049000000000,'mainnet','00000000',['cli-policy'])]:
            fs = findings(entry(amount=amount, network_name=network, fork_version=fork))
            self.assertEqual([f['source'] for f in fs if f['check_id'] == 'rules' and f['severity'] == 'error'], errors)

    def test_rules_withdrawal_credentials_prefixes_and_padding(self):
        for prefix, pad, spec, errors in [(0,0,'info',1),(0,1,'info',1),(1,0,'info',0),(2,0,'info',0),(1,1,'info',1),(2,1,'info',1),(3,0,'warn',1)]:
            wc = bytes([prefix])+bytes(10)+bytes([pad])+bytes.fromhex('22'*20)
            fs = [f for f in findings(entry(withdrawal_credentials=wc.hex())) if f['check_id'] == 'rules']
            self.assertEqual([f['severity'] for f in fs if f['source'] == 'spec'], [spec])
            self.assertEqual(sum(f['severity'] == 'error' for f in fs), errors)
            if prefix == 0:
                self.assertFalse(any('bytes 1 to 11' in f['message'] for f in fs))

    def test_signing_roots_cli_flag_and_unavailable_entry(self):
        value = entry(fork_version='90000069', deposit_message_root='00'*32)
        fs, signing = check_entries([value, entry(pubkey='bad'), None])
        self.assertEqual(signing[0]['domain'], roots.compute_deposit_domain(bytes.fromhex('90000069')).hex())
        self.assertEqual(signing[0]['signing_root'], roots.compute_signing_root(bytes.fromhex(BASE['deposit_message_root']), bytes.fromhex(signing[0]['domain'])).hex())
        self.assertIsNone(signing[1]['domain']); self.assertIsNone(signing[2]['signing_root'])
        with patch('deposit_data_check.cli.check_entries', return_value=(fs, signing)):
            plain = json.loads(run_cli('--json', 'samples/valid.json')[1])
            extended = json.loads(run_cli('--json', '--signing-roots', 'samples/valid.json')[1])
            self.assertEqual(plain['files'][0]['findings'], extended['files'][0]['findings'])
            self.assertIsNone(extended['files'][0]['signing_roots'][1]['domain'])
            self.assertIn('signing-root: unavailable', run_cli('--signing-roots', 'samples/valid.json')[1])

    def test_json_output_schema_with_and_without_signing_roots(self):
        for flag in [False, True]:
            args = ['--json'] + (['--signing-roots'] if flag else []) + ['tests/fixtures/empty.json']
            status, out, _ = run_cli(*args); obj = json.loads(out); f = obj['files'][0]
            self.assertEqual(status, 0); self.assertEqual(set(obj), {'files','footer'})
            self.assertEqual(set(f), {'file','entries','findings','summary'} | ({'signing_roots'} if flag else set()))
            if flag: self.assertEqual(f['signing_roots'], [])
            self.assertEqual(f['summary'], dict(entries=0, errors=0, warnings=0, info=0))
            status, out, _ = run_cli('--json', *(['--signing-roots'] if flag else []), 'samples/valid.json')
            obj = json.loads(out)
            f = obj['files'][0]
            self.assertEqual(status, 0)
            self.assertEqual(f['findings'][0], dict(index=0, check_id='rules', severity='info', source='spec', message='withdrawal credentials prefix 0x01 (execution address)'))

    def test_empty_array_and_non_object_elements(self):
        status, out, _ = run_cli('tests/fixtures/empty.json'); self.assertEqual(status, 0); self.assertIn('0 entries, 0 errors, 0 warnings, 0 info', out)
        status, out, _ = run_cli('--signing-roots', 'tests/fixtures/mixed.json'); self.assertEqual(status, 1)
        self.assertEqual(out.count('entry must be a JSON object'), 2); self.assertEqual(out.count('signing-root: unavailable'), 2); self.assertIn('[2] rules info spec', out)

    def test_strict_json_and_missing_file_exit_2(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_utf8 = os.path.join(tmpdir, 'invalid_utf8.bin')
            with open(bad_utf8, 'wb') as stream:
                stream.write(b'\xff\xfe')
            for path in ['tests/fixtures/nan.json', 'tests/fixtures/dup_key.json', 'tests/fixtures/not_array.json', bad_utf8, 'tests/fixtures/bom.json', 'tests/fixtures/nonexistent.json']:
                status, out, err = run_cli('samples/valid.json', path)
                self.assertEqual(status, 2); self.assertEqual(out, ''); self.assertTrue(err)

    def test_cli_missing_file_arg_unknown_flag_and_help_note(self):
        for args in [(), ('--bogus',), ('--j', 'samples/valid.json')]:
            status, out, err = run_cli(*args); self.assertEqual(status, 2); self.assertEqual(out, ''); self.assertTrue(err)
        status, out, _ = run_cli('--help'); self.assertEqual(status, 0)
        for word in ['top-up', 'registry state', 'BLS signatures']: self.assertIn(word, ' '.join(out.split()))

    def test_text_output_control_char_sanitization_and_multi_file_footer(self):
        with patch('deposit_data_check.cli.open', create=True, side_effect=lambda *a, **k: io.BytesIO(json.dumps([entry(network_name='custom\nnetwork')]).encode())):
            status, out, _ = run_cli('bad\nname', 'second\x7f')
        self.assertEqual(status, 1); self.assertIn('bad\\x0aname[0]', out); self.assertIn('second\\x7f:', out)
        self.assertEqual(out.count(cli.FOOTER), 1); self.assertTrue(out.endswith(cli.FOOTER+'\n'))
        self.assertEqual(cli.safe('a\x00b\x7f'), 'a\\x00b\\x7f')
        self.assertEqual(cli.safe('message\nline'), 'message\\x0aline')
        data = json.dumps([entry(network_name='\ud800')]).encode('utf-8')
        output = io.BytesIO()
        with patch('deposit_data_check.cli.open', create=True, return_value=io.BytesIO(data)):
            with contextlib.redirect_stdout(io.TextIOWrapper(output, encoding='utf-8', write_through=True)):
                status = cli.main(['surrogate.json'])
                text = output.getvalue().decode('utf-8')
        self.assertEqual(status, 0)
        self.assertIn("unknown network_name '\\ud800'", text)
        self.assertIn('surrogate.json: 1 entries, 0 errors, 0 warnings, 2 info\n', text)
        self.assertTrue(text.endswith(cli.FOOTER + '\n'))

    def test_committed_samples_end_to_end(self):
        info = 'rules info spec: withdrawal credentials prefix 0x01 (execution address)'
        lines = [f'samples/valid.json[{i}] {info}' for i in range(2)]
        summary = 'samples/valid.json: 2 entries, 0 errors, 0 warnings, 2 info'
        status, out, _ = run_cli('samples/valid.json'); self.assertEqual(status, 0); self.assertEqual(out, '\n'.join(lines+[summary, cli.FOOTER, '']))
        domain = '03000000f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a9'
        for i, root in enumerate(['f703145ee0aa2028d47bbc81d3365371d9ccd7b1136123779ebc25e920f101db','c135884f7bcd7fdc7a41af9f616b844ff5416cf3f4b8e25caa1ce988e6817ebb']):
            lines.append(f'samples/valid.json[{i}] signing-root: domain={domain} signing_root={root}')
        status, out, _ = run_cli('--signing-roots','samples/valid.json'); self.assertEqual(status, 0); self.assertEqual(out, '\n'.join(lines+[summary, cli.FOOTER, '']))
        status, out, _ = run_cli('samples/fail.json'); self.assertEqual(status, 1); self.assertTrue(out.endswith('samples/fail.json: 9 entries, 17 errors, 1 warnings, 8 info\n'+cli.FOOTER+'\n'))
        status, out, err = run_cli('samples/invalid.json'); self.assertEqual(status, 2); self.assertEqual(out, ''); self.assertTrue(err)


if __name__ == '__main__':
    unittest.main()
