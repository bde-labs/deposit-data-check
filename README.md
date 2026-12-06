# deposit-data-check

Offline checker for synthetic Ethereum validator deposit data JSON files verifying field shapes, recomputed SSZ deposit message/data roots, deposit amounts, withdrawal credentials, and fork versions.

[![Checks](https://github.com/bde-labs/deposit-data-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/deposit-data-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx`, install with `pipx`, or run the module from a clone (Python 3.9+, standard library only; no external packages or network access):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/deposit-data-check deposit-data-check path/to/deposit_data.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/deposit-data-check
deposit-data-check [--json] [--signing-roots] FILE.json...

# Or clone and run on bundled synthetic samples
git clone https://github.com/bde-labs/deposit-data-check.git && cd deposit-data-check
python3 -B -m deposit_data_check samples/valid.json
bash check
```

Example output on `samples/valid.json`:

```text
samples/valid.json[0] rules info spec: withdrawal credentials prefix 0x01 (execution address)
samples/valid.json[1] rules info spec: withdrawal credentials prefix 0x01 (execution address)
samples/valid.json: 2 entries, 0 errors, 0 warnings, 2 info
not verified offline: BLS signature, registry state, withdrawal address ownership
```

## Disclaimer and non-goals

This is an engineering demo for synthetic deposit data only. Never use it on or paste real deposit data.

- The tool does not verify BLS signatures and does not touch keys, mnemonics, or keystores.
- A valid-looking file can still be rejected on-chain.
- A top-up to an existing validator needs no valid signature, and offline tools cannot know beacon-chain registry state.
- Withdrawal address ownership is not verified.
- Computed deposit domain values are derived from the consensus spec formula and fork versions, not externally published official constants.

## CLI usage and exit codes

```sh
deposit-data-check [--json] [--signing-roots] FILE.json...
python3 -B -m deposit_data_check [--json] [--signing-roots] FILE.json...
```

- `--json`: emit structured JSON with `files` (each with `file`, `entries`, `findings`, `summary`, and optional `signing_roots`) and `footer`.
- `--signing-roots`: include derived deposit domains and signing roots from recomputed message roots and each entry's fork version.

Text output lists findings by file and entry, followed by summaries and a disclosure footer. Exit codes: `0` when no error findings occur, `1` when any entry has an error finding, `2` for usage errors or unreadable/strict-JSON failures (such as UTF-8 BOM, duplicate keys, `NaN`/`Infinity`, non-array top level, or invalid UTF-8).

## Tests

Run `bash check` to execute the unit tests and sample CLI checks offline.

## Contributing

Bug reports and feature requests are welcome in [Issues](https://github.com/bde-labs/deposit-data-check/issues). Questions and usage ideas belong in [Discussions](https://github.com/bde-labs/deposit-data-check/discussions).
