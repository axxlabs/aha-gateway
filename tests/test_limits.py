# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Axxlabs Limited
"""Per-address limits behind a proxy (security assessment 2026-12-03, SHA-08)."""

import asyncio

import pytest
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from sha_gateway.__main__ import PRIVATE_NETWORKS
from sha_gateway.protocol import PairStart

from .conftest import Computer


async def client_seen(peer: str, forwarded: str) -> str:
    seen = {}

    async def app(scope, _receive, _send):
        seen["client"] = scope["client"][0]

    mw = ProxyHeadersMiddleware(app, trusted_hosts=PRIVATE_NETWORKS)
    scope = {"type": "http", "client": (peer, 1234), "headers": [(b"x-forwarded-for", forwarded.encode())]}
    await mw(scope, None, None)
    return seen["client"]


async def test_the_proxy_on_a_private_network_names_the_client_and_no_one_else_can():
    assert await client_seen("172.18.0.2", "203.0.113.9") == "203.0.113.9"  # Caddy, on the container network
    assert await client_seen("198.51.100.1", "203.0.113.9") == "198.51.100.1"  # anyone else: their own address


async def test_new_computer_connections_are_limited_per_address(gateway):
    refused = 0
    for _ in range(12):
        c = Computer(gateway)
        try:
            await c.connect()
            await c.close()
        except Exception:
            refused += 1
    assert refused == 2  # ten at once, then one every six seconds


async def test_a_computers_code_goes_when_its_tunnel_closes(gateway, computer):
    await computer.connect()
    await computer.send(PairStart())
    code = (await computer.recv()).code
    assert gateway.hub.pairing._codes.get(code) is not None
    await computer.close()
    for _ in range(50):
        if gateway.hub.pairing._codes.get(code) is None:
            break
        await asyncio.sleep(0.02)
    assert gateway.hub.pairing._codes.get(code) is None


@pytest.mark.parametrize("n", [11])
async def test_pairing_codes_are_limited_per_address(gateway, computer, n):
    await computer.connect()
    busy = 0
    for _ in range(n):
        await computer.send(PairStart())
        if (await computer.recv()).t == "notice":
            busy += 1
    assert busy == 1
