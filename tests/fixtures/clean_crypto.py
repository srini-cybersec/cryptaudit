"""A fixture demonstrating safe cryptographic patterns (expected: no findings)."""

import hashlib
import os
import secrets
import ssl

import jwt
import requests


def strong_hash(data):
    return hashlib.sha256(data).hexdigest()


def safe_params():
    iv = os.urandom(12)
    salt = os.urandom(16)
    token = secrets.token_hex(32)
    return iv, salt, token


def secret_from_env():
    password = os.getenv("DB_PASSWORD")
    return password


def strong_kdf(pw, salt):
    iterations = 210000
    return hashlib.pbkdf2_hmac("sha256", pw, salt, iterations)


def strong_keys():
    from Crypto.PublicKey import RSA

    return RSA.generate(3072)


def secure_transport(url, token):
    requests.get(url, verify=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
    claims = jwt.decode(token, key="k", algorithms=["RS256"])
    return ctx, claims
