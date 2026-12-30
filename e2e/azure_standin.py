"""A stand-in for Microsoft Entra and Azure Key Vault, written from Microsoft's
documentation. Microsoft's own Python libraries work with it, see azure_sdk_test.py.

  azure_standin.py serve DIR ADDRESS    Entra on port 8443 and the key vault on 8444
  azure_standin.py machine DIR CLIENT   what a machine with a managed identity asks (169.254.169.254:80)
  azure_standin.py az ...               takes the commands of "store-setup" like the Azure CLI

It isn't Azure. How long Azure takes to apply a change isn't imitated.
"""
import base64
import hashlib
import http.server
import json
import os
import pathlib
import secrets
import ssl
import sys
import threading
import time
import urllib.parse
import uuid

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
AUDIENCE = "https://vault.azure.net"
ROLE = "Key Vault Secrets User"
SCOPE = "/subscriptions/0/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/"


def load(d):
    f = pathlib.Path(d) / "state.json"
    return json.loads(f.read_text()) if f.exists() else {"certs": [], "sp": False, "roles": [], "secrets": {}}


def save(d, s):
    t = pathlib.Path(d) / f"state.{os.getpid()}"
    t.write_text(json.dumps(s))
    t.rename(pathlib.Path(d) / "state.json")


def unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Refused(Exception):
    pass


def check_assertion(d, jwt, audience, used):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    h, p, sig = jwt.split(".")
    head, c = json.loads(unb64(h)), json.loads(unb64(p))
    kind = (head.get("alg"), "x5t#S256" in head, "x5t" in head)
    if kind[0] == "PS256" and kind[1]:
        pad, tag, digest = padding.PSS(padding.MGF1(hashes.SHA256()), hashes.SHA256().digest_size), "x5t#S256", hashes.SHA256()
    elif kind[0] == "RS256" and kind[2]:  # the older form, which Microsoft's libraries still use
        pad, tag, digest = padding.PKCS1v15(), "x5t", hashes.SHA1()
    else:
        raise Refused(f"AADSTS5002738: the header isn't right: {kind}")
    certs = [x509.load_pem_x509_certificate(x.encode()) for x in load(d)["certs"]]
    crt = next((x for x in certs if x.fingerprint(digest) == unb64(head[tag])), None)
    if not crt:
        raise Refused("AADSTS700027: The certificate with identifier used to sign the client assertion is not registered on application.")
    crt.public_key().verify(unb64(sig), f"{h}.{p}".encode(), pad, hashes.SHA256())
    now = time.time()
    if not crt.not_valid_before_utc.timestamp() <= now < crt.not_valid_after_utc.timestamp():
        raise Refused("AADSTS7000222: the certificate has expired")
    if c["iss"] != CLIENT or c["sub"] != CLIENT or c["aud"] != audience or not c.get("nbf", c["iat"]) - 300 <= now < c["exp"] or c["exp"] - now > 660 or c["jti"] in used:
        raise Refused("AADSTS700023: a claim of the assertion isn't right")
    used.add(c["jti"])


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True


def handler(d, kind, tokens, client=CLIENT):
    used = set()

    class H(http.server.BaseHTTPRequestHandler):
        def answer(self, code, body, **headers):
            b = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            for k, v in headers.items():
                self.send_header(k.replace("_", "-"), v)
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, f, *a):
            print(kind, self.client_address[0], f % a, flush=True)

        def token(self, seconds, form=int):
            t = secrets.token_urlsafe(40)
            tokens(t, time.time() + seconds)
            return {"token_type": "Bearer", "expires_in": form(seconds), "access_token": t}

        def do_POST(self):
            u = urllib.parse.urlsplit(self.path)
            q = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()))
            if kind != "entra" or u.path != f"/{TENANT}/oauth2/v2.0/token":
                return self.answer(404, {"error": "invalid_request", "error_description": "AADSTS90002: Tenant not found."})
            try:
                if (q["grant_type"], q["client_id"], q["scope"], q["client_assertion_type"]) != ("client_credentials", CLIENT, AUDIENCE + "/.default", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"):
                    raise Refused("AADSTS900144: The request body isn't right")
                check_assertion(d, q["client_assertion"], f"https://{self.headers['Host']}{u.path}", used)
                if not load(d)["sp"]:
                    raise Refused("AADSTS7000229: The client application is missing service principal in the tenant.")
            except Exception as e:  # noqa: BLE001 - everything that isn't right is refused
                return self.answer(401, {"error": "invalid_client", "error_description": f"{e or type(e).__name__}\r\nTrace ID: {uuid.uuid4()}", "error_codes": [700027]})
            self.answer(200, self.token(3599))

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            q = dict(urllib.parse.parse_qsl(u.query))
            if kind == "machine":
                if self.headers.get("Metadata") != "true" or "X-Forwarded-For" in self.headers:
                    return self.answer(400, {"error": "invalid_request", "error_description": "Required metadata header not specified"})
                if u.path != "/metadata/identity/oauth2/token" or q.get("api-version") != "2018-02-01" or q.get("resource") != AUDIENCE or q.get("client_id") != client:
                    return self.answer(400, {"error": "invalid_request", "error_description": "Identity not found"})
                return self.answer(200, self.token(3599, str))
            if kind == "entra":  # what Microsoft's libraries look up first
                at = f"https://{self.headers['Host']}/{TENANT}"
                return self.answer(200, {"token_endpoint": at + "/oauth2/v2.0/token", "authorization_endpoint": at + "/oauth2/v2.0/authorize", "issuer": at + "/v2.0"})
            bearer = self.headers.get("Authorization", "").removeprefix("Bearer ")
            if not tokens(bearer):
                return self.answer(401, {"error": {"code": "Unauthorized", "message": "AKV10000: Request is missing a Bearer or PoP token."}},
                                   WWW_Authenticate=f'Bearer authorization="https://{self.headers["Host"].split(":")[0]}:8443/{TENANT}", resource="{AUDIENCE}"')
            p = u.path.split("/")
            if len(p) < 3 or p[1] != "secrets" or not q.get("api-version"):
                return self.answer(400, {"error": {"code": "BadParameter", "message": "Method GET does not allow this operation"}})
            s = load(d)
            if p[2] not in s["roles"]:
                return self.answer(403, {"error": {"code": "Forbidden", "message": f"Caller is not authorized to perform action on resource.\r\nAction: 'Microsoft.KeyVault/vaults/secrets/getSecret/action'\r\nResource: '{p[2]}'", "innererror": {"code": "ForbiddenByRbac"}}})
            x = s["secrets"].get(p[2])
            if not x:
                return self.answer(404, {"error": {"code": "SecretNotFound", "message": f"A secret with (name/id) {p[2]} was not found in this key vault."}})
            if not x["enabled"]:
                return self.answer(403, {"error": {"code": "Forbidden", "message": "Operation get is not allowed on a disabled secret.", "innererror": {"code": "SecretDisabled"}}})
            self.answer(200, {"value": x["value"], "id": f"https://{self.headers['Host']}/secrets/{p[2]}/{x['version']}", "attributes": {"enabled": True, "created": x["at"], "updated": x["at"], "recoveryLevel": "Recoverable+Purgeable"}})

    return H


def tokens_in(d):
    """Tokens are kept as hashes in files, so that the servers share them and survive a restart."""
    t = pathlib.Path(d) / "tokens"
    t.mkdir(exist_ok=True)

    def f(tok, until=0):
        p = t / hashlib.sha256(tok.encode()).hexdigest()
        if until:
            p.write_text(str(until))
        return p.exists() and float(p.read_text()) > time.time()
    return f


def serve(d, ip):
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(f"{d}/cert.pem", f"{d}/key.pem")
    tok, ts = tokens_in(d), []
    for kind, port in (("entra", 8443), ("vault", 8444)):
        s = Server((ip, port), handler(d, kind, tok))
        s.socket = ctx.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
        ts.append(threading.Thread(target=s.serve_forever))
        ts[-1].start()
    print("ready", flush=True)


def put(d, name, value, enabled=True):
    s = load(d)
    s["secrets"][name] = {"value": value, "enabled": enabled, "version": uuid.uuid4().hex, "at": int(time.time())}
    save(d, s)


def az(a):
    """Checks each option, like the real one does. AZ_DIR is where the state is."""
    d = os.environ["AZ_DIR"]
    s = load(d)
    words = [x for x in a[:next((i for i, x in enumerate(a) if x.startswith("-")), len(a))]]
    rest, o = a[len(words):], {}
    while rest:
        k = rest.pop(0)
        o[k] = rest.pop(0) if rest and not rest[0].startswith("--") else True
    only = lambda *k: set(o) <= set(k) or sys.exit(f"unrecognized arguments: {set(o) - set(k)}")
    match " ".join(words):
        case "ad app credential reset":
            only("--id", "--cert", "--append", "--output")
            assert o["--id"] == CLIENT and o["--cert"].startswith("@")
            pem = pathlib.Path(o["--cert"][1:]).read_text()
            assert "PRIVATE" not in pem
            s["certs"] = (s["certs"] if "--append" in o else []) + [pem]
        case "ad sp show":
            only("--id", "--output")
            if not s["sp"]:
                sys.exit("does not exist")
        case "ad sp create":
            only("--id", "--output")
            s["sp"] = o["--id"] == CLIENT
        case "keyvault show":
            only("--name", "--query", "--output")
            assert (o["--query"], o["--output"]) == ("id", "tsv")
            print(SCOPE + o["--name"])
        case "role assignment create":
            only("--role", "--assignee", "--scope", "--output")
            assert o["--role"] == ROLE and o["--assignee"] == CLIENT and o["--scope"].startswith(SCOPE)
            s["roles"].append(o["--scope"].split("/secrets/")[1])
        case "role assignment list":
            only("--all", "--assignee", "--query", "--output")
            print("\n".join(s["roles"]))
        case x:
            sys.exit(f"'{x}' is misspelled or not recognized by the system.")
    save(d, s)


if __name__ == "__main__":
    match sys.argv[1]:
        case "serve":
            serve(*sys.argv[2:])
        case "machine":
            Server(("169.254.169.254", 80), handler(sys.argv[2], "machine", tokens_in(sys.argv[2]), sys.argv[3])).serve_forever()
        case "az":
            az(sys.argv[2:])
