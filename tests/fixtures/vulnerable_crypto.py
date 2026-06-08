"""Intentionally insecure sample used by the CryptAudit test suite.

Every line below maps to a CryptAudit source-code rule. This file is a FIXTURE,
not production code -- do not copy any pattern from it.
"""

import hashlib
import random
import ssl

import jwt
import requests
from Crypto.Cipher import ARC4, DES, PKCS1_v1_5, Blowfish


def weak_hashes(data):
    a = hashlib.md5(data).hexdigest()  # CA-SRC-001
    b = hashlib.sha1(data).hexdigest()  # CA-SRC-002
    c = hashlib.new("md4", data).hexdigest()  # CA-SRC-003
    return a, b, c


def weak_ciphers(key, data):
    d = DES.new(key, DES.MODE_ECB)  # CA-SRC-004 + CA-SRC-007
    e = ARC4.new(key)  # CA-SRC-005
    f = Blowfish.new(key, Blowfish.MODE_CBC)  # CA-SRC-006
    return d, e, f


def bad_params(data):
    iv = b"0000000000000000"  # CA-SRC-008
    salt = b"static_salt_value"  # CA-SRC-009
    token = random.randint(0, 999999)  # CA-SRC-010
    return iv, salt, token


def hardcoded_secret():
    password = "SuperSecretP@ssw0rd!"  # CA-SRC-011
    return password


def weak_kdf_and_keys(pw, salt):
    derived = hashlib.pbkdf2_hmac("sha256", pw, salt, 1000)
    iterations = 1000  # CA-SRC-012
    key = generate_rsa(1024)  # CA-SRC-013
    return derived, iterations, key


def generate_rsa(bits):
    from Crypto.PublicKey import RSA

    return RSA.generate(1024)  # CA-SRC-013


def insecure_transport(url, token):
    requests.get(url, verify=False)  # CA-SRC-014
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # CA-SRC-015
    claims = jwt.decode(token, verify=False)  # CA-SRC-016
    return ctx, claims


def insecure_rsa(key):
    cipher = PKCS1_v1_5.new(key)  # CA-SRC-017
    fallback = NullCipher()  # CA-SRC-018
    return cipher, fallback


SSL_CIPHERS = "RC4-SHA:NULL-MD5:HIGH"  # CA-SRC-019


def legacy_socket(sock):
    return ssl.wrap_socket(sock)  # CA-SRC-020
