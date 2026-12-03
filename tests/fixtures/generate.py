"""Writes encrypted fixtures with an implementation independent of muenc.

Usage: python3 generate.py FIXTURE_DIR
Reads keys/*, keys-pw/* and plain.bin; writes legacy, version-1 and multi-chunk version-2 files.
"""

import os
import struct
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"\0\0\0\0MUENC\0\0"
CIPHERS = {1: ("aes-256-gcm", AESGCM), 2: ("chacha20-poly1305", ChaCha20Poly1305)}


def public_key(directory, algorithm):
    with open(f"{directory}/{algorithm}/public_key.pem", "rb") as file:
        return serialization.load_pem_public_key(file.read())


def legacy(public, plaintext):
    data_key, nonce = os.urandom(32), os.urandom(16)
    oaep = padding.OAEP(padding.MGF1(hashes.SHA1()), hashes.SHA1(), None)
    wrapped = public.encrypt(data_key, oaep)
    return MAGIC + b"\0\0" + wrapped + nonce + AESGCM(data_key).encrypt(nonce, plaintext, None)


def rsa_material(public):
    data_key = os.urandom(32)
    oaep = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
    return 1, public.encrypt(data_key, oaep), data_key


def x25519_material(public):
    ephemeral = x25519.X25519PrivateKey.generate()
    material = ephemeral.public_key().public_bytes_raw()
    info = material + public.public_bytes_raw()
    hkdf = HKDF(hashes.SHA256(), 32, b"MUENC-X25519-HKDF-SHA256-v1", info)
    return 2, material, hkdf.derive(ephemeral.exchange(public))


def header(version, key_id, cipher_id, material, nonce):
    fields = struct.pack(">HHHIHH", version, key_id, cipher_id, len(material), len(nonce), 16)
    return MAGIC + fields + material + nonce


def version1(key_id, cipher_id, material, data_key, plaintext):
    nonce = os.urandom(12)
    aad = header(1, key_id, cipher_id, material, nonce)
    return aad + CIPHERS[cipher_id][1](data_key).encrypt(nonce, plaintext, aad)


def version2(key_id, cipher_id, material, data_key, plaintext, chunk_size):
    nonce = os.urandom(12)
    aad = header(2, key_id, cipher_id, material, nonce) + struct.pack(">I", chunk_size)
    aead = CIPHERS[cipher_id][1](data_key)
    chunks = [plaintext[start : start + chunk_size] for start in range(0, len(plaintext), chunk_size)]
    if not chunks or len(chunks[-1]) == chunk_size:
        chunks.append(b"")
    body = b""
    for index, chunk in enumerate(chunks):
        mask = index.to_bytes(8, "big") + bytes([index == len(chunks) - 1])
        chunk_nonce = nonce[:3] + bytes(a ^ b for a, b in zip(nonce[3:], mask))
        body += aead.encrypt(chunk_nonce, chunk, aad)
    return aad + body


def main(directory):
    with open(f"{directory}/plain.bin", "rb") as file:
        plaintext = file.read()
    rsa = public_key(f"{directory}/keys", "rsa")
    files = {
        "legacy.rsa.enc": legacy(rsa, plaintext),
        "pw.legacy.rsa.enc": legacy(public_key(f"{directory}/keys-pw", "rsa"), plaintext),
    }
    for cipher_id, (cipher_name, _) in CIPHERS.items():
        for algorithm, establish in [("rsa", rsa_material), ("x25519", x25519_material)]:
            key_id, material, data_key = establish(public_key(f"{directory}/keys", algorithm))
            files[f"v1.{algorithm}.{cipher_name}.enc"] = version1(
                key_id, cipher_id, material, data_key, plaintext
            )
            key_id, material, data_key = establish(public_key(f"{directory}/keys", algorithm))
            files[f"chunked.{algorithm}.{cipher_name}.enc"] = version2(
                key_id, cipher_id, material, data_key, plaintext, 64
            )
    for name, content in files.items():
        with open(f"{directory}/{name}", "wb") as file:
            file.write(content)


main(sys.argv[1])
