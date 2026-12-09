#!/usr/bin/env -S uv run

"""
Destination checks: the read-only web is the public internet. Addresses on
your network, on the host and in the cloud metadata range are refused unless
you allowed the host.
"""

import asyncio
import ipaddress
import socket


def is_public(address: str) -> bool:
	"""
	This function tells whether an IP address belongs to the public internet.
	Private, loopback, link-local, shared (CGNAT), reserved and multicast
	addresses are not public, also when written as IPv4-mapped IPv6.
	"""
	ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(
		address.split("%", 1)[0]
	)
	if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
		ip = ip.ipv4_mapped
	return ip.is_global and not ip.is_multicast


async def resolve(host: str, port: int) -> list[str]:
	"""
	This function returns every address a host name resolves to, in the order
	of the resolver.
	"""
	loop: asyncio.AbstractEventLoop = asyncio.get_running_loop()
	infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
	addresses: list[str] = []
	for info in infos:
		address: str = str(info[4][0])
		if address not in addresses:
			addresses.append(address)
	return addresses
