"""Static analysis fixture. Never import or run this module."""
import ast
import hashlib as hashes
import os
import pickle as codec
import requests
import subprocess
import tempfile
import yaml


def review(value, cursor):
    eval(value)
    codec.loads(value)
    subprocess.run(value, shell=True)
    os.system(f"example {value}")
    hashes.md5(value)
    requests.get(value, verify=False)
    cursor.execute(f"SELECT {value}")
    tempfile.mktemp()
    api_key = "SyntheticOnly_1234"
    yaml.load(value, Loader=yaml.Loader)
    return api_key


def controls(value, cursor):
    ast.literal_eval(value)
    hashes.sha256(value)
    subprocess.run(["example", value], check=True)
    requests.get(value, verify=True)
    cursor.execute("SELECT ?", (value,))
    yaml.safe_load(value)
    return tempfile.NamedTemporaryFile()
