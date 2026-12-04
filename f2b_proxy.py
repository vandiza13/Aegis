# Official Cloudflare edge ranges (https://www.cloudflare.com/ips/).
# Used to decide whether a proxy header can be trusted: only a request that
# actually arrived from a Cloudflare edge may set the client IP.
CF_RANGES = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)

import ipaddress

_NETS = tuple(ipaddress.ip_network(c) for c in CF_RANGES)
LOCAL_PEERS = ("127.0.0.1", "::1")


def is_cloudflare(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address((addr or "").strip())
    except ValueError:
        return False
    return any(ip in n for n in _NETS)


def _xff_hops(xff: str | None) -> list[str]:
    return [h.strip() for h in (xff or "").split(",") if h.strip()]


def resolve_client_ip(peer: str, xff: str | None, cf_connecting_ip: str | None) -> str:
    """Address the rate limiter must bucket on.

    THINK: which hop can a client not forge?

    * A direct connection (the push agents) has no proxy in front: the socket
      peer is the truth, and any XFF / CF-Connecting-IP it sends is a lie.
    * Behind one trusted local proxy (Caddy) the last XFF hop is appended by
      that proxy, so it cannot be forged -- but when Cloudflare is *also* in
      front, that last hop is the CF edge, not the client.
    * In the two-proxy case the client is CF-Connecting-IP when that header
      survives, and otherwise the hop immediately before the edge (Cloudflare
      appends the client, then Caddy appends the edge). Either way the anchor is
      the last hop: an attacker cannot put a Cloudflare address there, because
      Caddy appends their real socket address.
    """
    peer = (peer or "unknown").strip()
    hops = _xff_hops(xff)
    last = hops[-1] if hops else None

    if peer not in LOCAL_PEERS:
        return peer                       # direct client: socket address wins

    if last and is_cloudflare(last):
        cf = (cf_connecting_ip or "").strip()
        if cf:
            return cf                     # Cloudflare forwarded the client
        if len(hops) >= 2 and not is_cloudflare(hops[-2]):
            return hops[-2]               # hop in front of the edge
        return last

    if last:
        return last                       # single trusted proxy
    return peer
