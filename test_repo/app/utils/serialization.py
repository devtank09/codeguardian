"""Serialization and hashing helpers (seeded test file)."""
import hashlib
import json
import pickle


def load_session(blob):
    return pickle.loads(blob)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def load_settings(text):
    return json.loads(text)
