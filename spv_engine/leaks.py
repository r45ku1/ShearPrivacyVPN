"""Leak paths the guards close on every platform, besides plain DNS and IPv6.

DNS over HTTPS to the well-known public resolvers, outside the tunnel (inside it, DoH
is only another web request that leaves from ShearVPN), and the local name protocols
that announce or ask names on the user's own network: mDNS (5353) and LLMNR (5355).
"""

# IPv4 addresses of the large public DoH resolvers (IPv6 never leaves at all).
DOH_RESOLVERS_V4 = (
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",  # Cloudflare
    "8.8.8.8", "8.8.4.4",  # Google
    "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11",  # Quad9
    "208.67.222.222", "208.67.220.220",  # OpenDNS
    "94.140.14.14", "94.140.15.15",  # AdGuard
    "185.228.168.9", "185.228.169.9",  # CleanBrowsing
    "45.90.28.0", "45.90.30.0",  # NextDNS
    "194.242.2.2",  # Mullvad
    "76.76.2.0", "76.76.10.0",  # Control D
)
DOH_PORT = 443
LOCAL_NAME_PORTS = (5353, 5355)  # mDNS, LLMNR
