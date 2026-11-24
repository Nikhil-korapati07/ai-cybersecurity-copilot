"""
D1 - DNS liveness check (stdlib only).

Resolves the registrable domain via the system resolver with a hard
timeout. SECURITY PROPERTIES:

  * never connects to the resolved address (resolution only)
  * never returns or stores the resolved IP strings
  * private / loopback / link-local / reserved answers are detected
    internally and reported only as a boolean flag
  * failures degrade to status="unavailable" which contributes ZERO
    risk points ("no data" is never interpreted as safe)
"""

import concurrent.futures
import ipaddress
import re
import socket

RegistrableDomainPattern = re.compile(
    r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$"
)


def is_valid_registrable_domain(name: str) -> bool:
    return bool(name) and bool(RegistrableDomainPattern.match(name.lower()))


def _resolve(registrable: str):
    infos = socket.getaddrinfo(registrable, None)
    return [info[4][0] for info in infos]


def _classify(addresses):
    """Return (resolves, resolves_private). IPs are never retained."""
    if not addresses:
        return False, False
    private = False
    for raw in addresses:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            private = True
    return True, private


def check_dns_liveness(registrable: str, timeout_seconds: float = 2.0) -> dict:
    """Resolve `registrable` and return security evidence only."""
    base = {"source": "EXTERNAL_INTELLIGENCE"}

    name = (registrable or "").strip().lower()
    if not is_valid_registrable_domain(name):
        return {**base, "status": "unavailable",
                "error": "invalid registrable domain"}

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        future = executor.submit(_resolve, name)
        try:
            addresses = future.result(timeout=timeout_seconds)
        except concurrent.futures.TimeoutError:
            return {**base, "status": "unavailable",
                    "error": "dns timeout"}
        except socket.gaierror as error:
            no_name_codes = {
                code
                for code in (
                    getattr(socket, "EAI_NONAME", None),
                    getattr(socket, "EAI_NODATA", None),
                )
                if code is not None
            }
            if error.errno in no_name_codes:
                return {**base, "status": "success", "resolves": False}
            return {**base, "status": "unavailable",
                    "error": "dns resolution failed"}
        except OSError as error:
            return {**base, "status": "unavailable",
                    "error": type(error).__name__}

        resolves, resolves_private = _classify(addresses)
        return {
            **base,
            "status": "success",
            "resolves": resolves,
            "resolves_private": resolves_private,
        }
    finally:
        executor.shutdown(wait=False)