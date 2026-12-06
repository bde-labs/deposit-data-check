"""Validate deposit entries and attribute findings to their source."""
import re
from .roots import deposit_message_root, deposit_data_root_ssz, deposit_data_root_contract, compute_deposit_domain, compute_signing_root

UINT64_MAX = (1 << 64) - 1
MIN_AMOUNT_GWEI = 1_000_000_000
MAX_CLI_AMOUNT_GWEI = 2_048_000_000_000
NETWORKS = {'mainnet': '00000000', 'sepolia': '90000069', 'hoodi': '10000910', 'plataberget': '10733183', 'ephemery': '1000101b', 'gnosis': '00000064', 'chiado': '0000006f'}
HEX_FIELDS = {'pubkey': 96, 'withdrawal_credentials': 64, 'signature': 192, 'deposit_message_root': 64, 'deposit_data_root': 64, 'fork_version': 8}


def check_entries(entries: list, contract_root_fn=deposit_data_root_contract) -> tuple[list[dict], list[dict]]:
    findings, signing = [], []
    for index, entry in enumerate(entries):
        def add(check_id, severity, source, message):
            findings.append(dict(index=index, check_id=check_id, severity=severity, source=source, message=message))
        unavailable = dict(index=index, domain=None, signing_root=None)
        if not isinstance(entry, dict):
            add('shape', 'error', 'spec', 'entry must be a JSON object')
            signing.append(unavailable)
            continue
        valid = {}
        for field, length in HEX_FIELDS.items():
            value = entry.get(field)
            if field not in entry:
                add('shape', 'error', 'spec', f"missing required field '{field}'")
            elif not isinstance(value, str) or re.fullmatch(rf'[0-9a-f]{{{length}}}', value) is None:
                add('shape', 'error', 'spec', f"field '{field}' must be {length} lowercase hexadecimal digits")
            else:
                valid[field] = bytes.fromhex(value)
        amount = entry.get('amount')
        amount_integer = isinstance(amount, int) and not isinstance(amount, bool)
        if 'amount' not in entry:
            add('shape', 'error', 'spec', "missing required field 'amount'")
        elif not amount_integer:
            add('shape', 'error', 'spec', "field 'amount' must be an integer")
        elif amount < 0:
            add('shape', 'error', 'spec', "field 'amount' must be a non-negative integer less than 2^64")
        elif amount > UINT64_MAX:
            add('shape', 'error', 'spec', f"field 'amount' exceeds uint64 maximum ({UINT64_MAX})")
        else:
            valid['amount'] = amount
        for field in ('network_name', 'deposit_cli_version'):
            value = entry.get(field)
            if field not in entry:
                add('shape', 'error', 'spec', f"missing required field '{field}'")
            elif not isinstance(value, str) or not value or value != value.strip() or re.search(r'[\x00-\x1f\x7f]', value):
                add('shape', 'error', 'spec', f"field '{field}' must be a non-empty trimmed string without ASCII control characters")
            else:
                valid[field] = value
        if 'network_name' in valid and 'fork_version' in valid:
            name, fork = valid['network_name'], valid['fork_version'].hex()
            matched = next((n for n, f in NETWORKS.items() if f == fork), None)
            if name in NETWORKS and fork != NETWORKS[name]:
                message = f"network '{name}' expects fork version {NETWORKS[name]}"
                if matched:
                    message += f"; fork version matches {matched}"
                add('shape', 'warn', 'cli-policy', message)
            elif name not in NETWORKS:
                message = f"unknown network_name '{name}'; " + (f'fork version matches {matched}' if matched else 'fork version is not in the known table')
                add('shape', 'info', 'cli-policy', message)
        prerequisites = all(k in valid for k in ('pubkey', 'withdrawal_credentials', 'amount'))
        if prerequisites:
            pk, wc, amount = (valid[k] for k in ('pubkey', 'withdrawal_credentials', 'amount'))
            msg = deposit_message_root(pk, wc, amount)
            if 'deposit_message_root' in valid and valid['deposit_message_root'] != msg:
                add('roots', 'error', 'spec', f'stated deposit_message_root does not match recomputed {msg.hex()}')
            if 'signature' in valid:
                ssz = deposit_data_root_ssz(pk, wc, amount, valid['signature'])
                contract = contract_root_fn(pk, wc, amount, valid['signature'])
                if ssz != contract:
                    add('roots', 'error', 'contract', f'implementation disagreement: SSZ {ssz.hex()} != contract {contract.hex()}')
                if 'deposit_data_root' in valid and valid['deposit_data_root'] != ssz:
                    add('roots', 'error', 'contract', f'stated deposit_data_root does not match recomputed {ssz.hex()}')
            if 'fork_version' in valid:
                domain = compute_deposit_domain(valid['fork_version'])
                unavailable = dict(index=index, domain=domain.hex(), signing_root=compute_signing_root(msg, domain).hex())
        signing.append(unavailable)
        if amount_integer and entry['amount'] >= 0:
            amount = entry['amount']
            if amount < MIN_AMOUNT_GWEI:
                add('rules', 'error', 'contract', f'amount {amount} Gwei is below the 1 ETH (1000000000 Gwei) deposit contract minimum')
            if amount > UINT64_MAX:
                add('rules', 'error', 'contract', f'amount {amount} exceeds uint64 maximum ({UINT64_MAX})')
        if 'withdrawal_credentials' in valid:
            wc = valid['withdrawal_credentials']
            prefix = wc[0]
            labels = {0: 'BLS', 1: 'execution address', 2: 'compounding'}
            if prefix in labels:
                add('rules', 'info', 'spec', f'withdrawal credentials prefix 0x{prefix:02x} ({labels[prefix]})')
            else:
                add('rules', 'warn', 'spec', f'unknown withdrawal credentials prefix 0x{prefix:02x}')
            if prefix == 0:
                add('rules', 'error', 'cli-policy', 'withdrawal credentials prefix 0x00 rejected by the CLI; the consensus spec accepts 0x00')
            elif prefix not in (1, 2):
                add('rules', 'error', 'cli-policy', f'withdrawal credentials prefix 0x{prefix:02x} rejected by the CLI (only 0x01 and 0x02 are accepted)')
            elif wc[1:12] != bytes(11):
                add('rules', 'error', 'cli-policy', f'withdrawal credentials bytes 1 to 11 must be zero for prefix 0x{prefix:02x}')
        if amount_integer and entry['amount'] >= 0:
            amount = entry['amount']
            if amount < MIN_AMOUNT_GWEI:
                add('rules', 'error', 'cli-policy', f'amount {amount} Gwei is below the 1 ETH (1000000000 Gwei) CLI minimum')
            if amount > MAX_CLI_AMOUNT_GWEI:
                add('rules', 'error', 'cli-policy', f'amount {amount} Gwei exceeds the 2048 ETH (2048000000000 Gwei) CLI maximum')
    return findings, signing
