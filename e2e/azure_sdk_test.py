"""Reads a secret from the stand-in with Microsoft's own Python libraries, to
show that the stand-in doesn't only fit Lockdown.

  pip install azure-identity azure-keyvault-secrets && python3 azure_sdk_test.py
"""
import os
import pathlib
import subprocess
import sys
import tempfile
import time

import azure_standin as standin
from azure.core.exceptions import ClientAuthenticationError, HttpResponseError
from azure.identity import CertificateCredential
from azure.keyvault.secrets import SecretClient

IP = "127.0.0.9"
for v in [v for v in os.environ if v.lower().endswith("_proxy")]:
    del os.environ[v]
with tempfile.TemporaryDirectory() as t:
    d = pathlib.Path(t)
    new = "openssl req -x509 -newkey {} -nodes -days 3 -keyout {} -out {} -subj /CN={}"
    ec = "ec -pkeyopt ec_paramgen_curve:P-256"
    for c in (new.format(ec, d / "ca.key", d / "ca.pem", "ca") + " -addext keyUsage=critical,keyCertSign",
              new.format(ec, d / "key.pem", d / "cert.pem", "azure") + f" -CA {d}/ca.pem -CAkey {d}/ca.key -addext subjectAltName=IP:{IP} -addext basicConstraints=critical,CA:FALSE",
              new.format("rsa:2048", d / "app.key", d / "app.pem", "app")):
        subprocess.run(c.split(), check=True, capture_output=True)
    p = subprocess.Popen([sys.executable, "-u", standin.__file__, "serve", t, IP], stdout=subprocess.PIPE, text=True)
    try:
        p.stdout.readline()
        standin.put(d, "demo", "synthetic value")
        both = d / "both.pem"
        both.write_text((d / "app.key").read_text() + (d / "app.pem").read_text())

        def read(name="demo"):
            c = CertificateCredential(standin.TENANT, standin.CLIENT, str(both), authority=f"https://{IP}:8443", disable_instance_discovery=True, connection_verify=str(d / "ca.pem"))
            return SecretClient(f"https://{IP}:8444", c, verify_challenge_resource=False, connection_verify=str(d / "ca.pem")).get_secret(name)
        try:
            read()
            sys.exit("an unknown certificate was accepted")
        except ClientAuthenticationError as e:
            assert "AADSTS700027" in str(e), e
        standin.save(d, standin.load(d) | {"certs": [(d / "app.pem").read_text()], "sp": True})
        try:
            read()
            sys.exit("no role was needed")
        except HttpResponseError as e:
            assert e.status_code == 403 and e.error.innererror["code"] == "ForbiddenByRbac", e
        standin.save(d, standin.load(d) | {"roles": ["demo"]})
        s = read()
        assert s.value == "synthetic value" and s.properties.version and s.properties.enabled and s.properties.created_on.timestamp() <= time.time()
        print("Microsoft's libraries sign in, are refused without a role, and read the secret")
    finally:
        p.kill()
