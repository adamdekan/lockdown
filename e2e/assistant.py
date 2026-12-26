"""An assistant that runs somewhere else, on the Python SDK of the Model Context
Protocol. It registers itself. Usage: assistant.py URL REDIRECT CA. It prints
{"open": address} when its person has to log in and reads the address where the
browser ended up. After that every line in is [tool, arguments], or "tools"."""
import asyncio
import json
import ssl
import sys

import httpx2
from mcp import Client
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientMetadata
from urllib.parse import parse_qs, urlparse


class Store:
    tokens = client = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, t):
        self.tokens = t

    async def get_client_info(self):
        return self.client

    async def set_client_info(self, c):
        self.client = c


def say(x):
    print(json.dumps(x), flush=True)


async def hear():
    return (await asyncio.to_thread(sys.stdin.readline)).strip()


async def opened():
    q = parse_qs(urlparse(await hear()).query)
    if "error" in q:
        raise RuntimeError(q["error"][0] + ": " + q.get("error_description", [""])[0])
    return AuthorizationCodeResult(code=q["code"][0], state=q["state"][0], iss=q.get("iss", [None])[0])


async def open_page(url):
    say({"open": url})


async def main():
    url, redirect, ca = sys.argv[1:]
    store = Store()
    auth = OAuthClientProvider(url, OAuthClientMetadata(client_name="Python assistant", redirect_uris=[redirect], grant_types=["authorization_code", "refresh_token"], token_endpoint_auth_method="none"),
                               store, open_page, opened)
    async with httpx2.AsyncClient(auth=auth, verify=ssl.create_default_context(cafile=ca), timeout=30, trust_env=False) as h:
        async with Client(streamable_http_client(url, http_client=h)) as c:
            say({"tools": [t.name for t in (await c.list_tools()).tools]})
            while line := await hear():
                try:
                    if line == "refresh":  # as if the access token had run out
                        auth.context.token_expiry_time = 1
                        old = store.tokens.access_token
                        await c.list_tools()
                        say({"new": old != store.tokens.access_token})
                        continue
                    if line == "token":
                        say({"token": store.tokens.access_token})
                        continue
                    tool, args = json.loads(line)
                    r = await c.call_tool(tool, args)
                    say({"error": bool(r.is_error), "text": " ".join(x.text for x in r.content), "data": r.structured_content})
                except Exception as e:  # noqa: BLE001 - the test reads it
                    say({"error": True, "text": f"{type(e).__name__}: {e}"})


try:
    asyncio.run(main())
except BaseException as e:  # noqa: BLE001
    while isinstance(e, BaseExceptionGroup):
        e = e.exceptions[0]
    say({"failed": f"{type(e).__name__}: {e}"})
