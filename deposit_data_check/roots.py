"""Deposit roots using SHA-256 and fixed-size SSZ chunks."""
from hashlib import sha256


def digest(data: bytes) -> bytes:
    return sha256(data).digest()


def merkleize(chunks: list[bytes]) -> bytes:
    chunks = list(chunks)
    if not chunks:
        return bytes(32)
    size = 1 << (len(chunks) - 1).bit_length()
    chunks.extend([bytes(32)] * (size - len(chunks)))
    while len(chunks) > 1:
        chunks = [digest(chunks[i] + chunks[i + 1]) for i in range(0, len(chunks), 2)]
    return chunks[0]


def hash_tree_root_bytes48(pubkey: bytes) -> bytes:
    return merkleize([pubkey[:32], pubkey[32:] + bytes(16)])


def hash_tree_root_bytes96(signature: bytes) -> bytes:
    return merkleize([signature[:32], signature[32:64], signature[64:96]])


def hash_tree_root_uint64(amount: int) -> bytes:
    return amount.to_bytes(8, 'little') + bytes(24)


def deposit_message_root(pubkey: bytes, withdrawal_credentials: bytes, amount: int) -> bytes:
    return merkleize([hash_tree_root_bytes48(pubkey), withdrawal_credentials, hash_tree_root_uint64(amount)])


def deposit_data_root_ssz(pubkey: bytes, withdrawal_credentials: bytes, amount: int, signature: bytes) -> bytes:
    return merkleize([hash_tree_root_bytes48(pubkey), withdrawal_credentials, hash_tree_root_uint64(amount), hash_tree_root_bytes96(signature)])


def deposit_data_root_contract(pubkey: bytes, withdrawal_credentials: bytes, amount: int, signature: bytes) -> bytes:
    pubkey_root = digest(pubkey + bytes(16))
    sig_root = digest(digest(signature[:64]) + digest(signature[64:] + bytes(32)))
    return digest(digest(pubkey_root + withdrawal_credentials) + digest(hash_tree_root_uint64(amount) + sig_root))


def compute_deposit_domain(fork_version_bytes: bytes) -> bytes:
    return bytes.fromhex('03000000') + digest(fork_version_bytes + bytes(60))[:28]


def compute_signing_root(recomputed_message_root: bytes, domain: bytes) -> bytes:
    return digest(recomputed_message_root + domain)
