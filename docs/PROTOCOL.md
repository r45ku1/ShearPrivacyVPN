# RPT v3: the Shear Privacy VPN protocol

RPT is the tunnel protocol of Restore Privacy, written by Raskul. Version 3 keeps its
handshake and makes every session frame sealed. The reference code is `spv/` (Python);
`tests/vectors/rpt3.json` is a recorded exchange every port must reproduce (its keys are
test keys made for the vector only).

All integers are big-endian. `||` is concatenation. `SHA256`, `HKDF` (HKDF-SHA256),
`ChaCha20-Poly1305` (RFC 8439, 12-byte nonce, 16-byte tag), `Ed25519`, `X25519` are the
usual primitives. Transport: UDP, one frame per datagram. Node port 44044.

## Groups

ElGamal and Pedersen run in the RFC 3526 2048-bit MODP group: `P` (group 14), `G = 2`,
`Q = (P - 1) / 2`. Numbers on the wire are 256 bytes.

- ElGamal public key `y = G^x mod P`, 256 bytes.
- Message encoding (for a 32-byte key `k`): `m = int(len(k) as 1 byte || k || 16 random bytes)`.
  Decoding takes the minimal big-endian bytes of `m`, reads the length byte `L` and the next `L` bytes.
- Encrypt: random `e` in `[1, Q)`; `c1 = G^e`, `c2 = m * y^e mod P`; ciphertext `c1(256) || c2(256)`.
  Decrypt: `m = c2 * (c1^x)^-1 mod P`. A node refuses `c1` or `c2` outside `(0, P)`.
- Pedersen second generator: `acc = SHA256("rpt-pedersen-h-v1" || G as 256 bytes)`, extended
  by `acc = acc || SHA256(acc)` until 256 bytes; `t = int(acc[:256]) mod P` (3 if `t <= 1`);
  `H = t^2 mod P` (if `H <= 1`, `H = (t + 2)^2 mod P`).
- Commit to bytes `b`: `m = int(SHA256(b)) mod Q`, random `r` in `[1, Q)`,
  `C = G^m * H^r mod P` (256 bytes). Opening: `m` as 32 bytes `|| r` as 256 bytes (288 bytes).

## Frames

Every frame starts `"RPT3" || type(1)`.

| type | name | after the 5-byte header |
|---|---|---|
| 1 | CLIENT_HELLO | client_pub(32) commit(256) u32 hybrid_len hybrid(hybrid_len) sig(64), nothing after |
| 2 | SERVER_HELLO | commit(256) session_id(8) nonce(12) sealed(..) |
| 3 | DATA | session_id(8) counter(u64) nonce(12) sealed(one IPv4 packet) |
| 4 | PING | same layout, empty payload (client to node) |
| 5 | PONG | same layout, empty payload (node to client) |
| 6 | BYE | same layout, empty payload (client to node: forget this session) |
| 7 | COOKIE | cookie(16), nothing after (node to client) |
| 8 | HELLO_COOKIE | cookie(16) then a whole CLIENT_HELLO frame (client to node) |

## Cookie

A bare CLIENT_HELLO costs the node one HMAC and gets only a COOKIE back (21 bytes, smaller
than the hello, so the node is no amplifier), with no state kept. The client sends the
same CLIENT_HELLO again inside a HELLO_COOKIE; only a cookie that checks out reaches the
hello limits and the ElGamal work. So a sender has to receive at the address it claims.

```
epoch  = floor(unix_time / 30)
cookie = HMAC-SHA256(cookie_key, "RPT3-COOKIE|" || ipv4(4) || u16 port || u64 epoch)[:16]
```

`cookie_key` is 32 random bytes made when the node starts, held in memory only. The node
takes this epoch's cookie and the last one's. A session opened by a hello stays
unconfirmed until a session frame from the client opens; an unconfirmed session is
dropped after 10 s.

## Handshake

Client, for each connection (no key is reused across connections):

1. Fresh Ed25519 key `d` (`client_pub`), fresh X25519 key `e_c`, random 32-byte `client_nonce`.
2. `(commit, opening) = Commit(client_nonce)`.
3. `payload = client_nonce || opening(288) || X25519_pub(e_c)(32)` (352 bytes).
4. `hybrid = ElGamal(node_pub, k)(512) || n(12) || ChaCha20-Poly1305(k, n, payload, aad="RPT3-HYBRID")`, `k` random 32 bytes.
5. `sig = Ed25519_sign(d, "RPT3-CLIENT-HELLO|" || client_pub || commit || hybrid)`.

Node: checks the signature, opens `hybrid` with its ElGamal key (wrapped key must be
32 bytes, payload exactly 352), checks `opening` opens `commit` and that its `m` equals
`int(SHA256(client_nonce)) mod Q`. Then picks `session_id` (8 random bytes), a tunnel
address, fresh X25519 `e_n`, random `server_nonce`, `(s_commit, s_opening) = Commit(server_nonce)`:

```
plain     = server_nonce(32) || s_opening(288) || vpn_ip(4) || gateway_ip(4) || u16 mtu || X25519_pub(e_n)(32)
hello_key = HKDF(ikm = SHA256(client_nonce || client_pub || "|hello"), salt = client_nonce[:16], info = "rpt-v3 hello")
sealed    = ChaCha20-Poly1305(hello_key, nonce, plain, aad = "RPT3-SERVER-HELLO" || session_id || s_commit)
```

Only the holder of the node's ElGamal key can know `client_nonce`, so a SERVER_HELLO that
opens proves the node. The client also checks `s_opening` against `s_commit` and
`server_nonce`, and that 576 <= mtu <= 1500.

Session keys, both sides:

```
shared = SHA256("RPT3-SESSION|" || SHA256(CLIENT_HELLO frame) || SHA256(s_commit)
                || client_nonce || server_nonce || session_id || X25519(e, peer))
key_c2n = HKDF(shared, salt = client_nonce[:16], info = "rpt-v3 client to node")
key_n2c = HKDF(shared, salt = client_nonce[:16], info = "rpt-v3 node to client")
```

## Session frames

`sealed = ChaCha20-Poly1305(key, nonce, payload, aad = "RPT3" || type || session_id || u64 counter)`,
nonce 12 random bytes. Each direction counts its frames from 1. A receiver keeps a
2048-wide sliding window and refuses a counter it has seen or one older than the window.

A frame that does not open changes nothing. Only a frame that opens may move the
node's return address for the session (roaming). The node:

- answers PING with PONG; forgets the session on BYE or after 180 s without a frame
  (10 s while it is unconfirmed);
- writes a DATA payload to its tunnel only when the packet's source is the session's
  address and its destination is a global unicast address that is not one of the host's
  own, or the gateway on UDP or TCP port 53 (no client can reach another client, the
  host itself, the host's networks or the cloud's metadata service);
- limits hellos (4 per 10 s per source, 20 per second in all, 250 sessions, at most 4096
  sources tracked) and TCP DNS (32 connections at once).

The client sends PING every 10 s and treats 35 s without an opened frame as a lost link.

## The tunnel

The node gives `10.77.0.0/24`: gateway `10.77.0.1` (also the resolver, UDP and TCP 53),
clients from `10.77.0.2`. Clients route `0.0.0.0/1` and `128.0.0.0/1` into the tunnel,
send all DNS to the gateway, and block while connected: DNS (53, 853) elsewhere, DNS over
HTTPS (443) to the well-known public resolvers outside the tunnel, mDNS (5353) and LLMNR
(5355), and all IPv6 but link-local. On Windows "outside the tunnel" means any local
address but the tunnel's own, and the engine refuses to connect while another interface
holds a `10.77.0.x` address. With the kill switch, nothing else leaves outside the tunnel
but the RPT port to the node.

## Control API (engine and app, loopback only)

`http://127.0.0.1:47830`. Every call but hello needs `Authorization: Bearer <pairing code>`
(24 characters from `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`, shown in groups of four; dashes
and case are ignored). There must be exactly one Host header, `127.0.0.1:47830` or
`localhost:47830`, and no Origin header (a browser's request is refused with 403).
POST bodies are `application/json`, at most 4096 bytes. There is no CORS and no OPTIONS.
A connection that has not sent its request within 5 s is closed, and at most 4 are
served at once (a fifth is closed unanswered).

| call | body | answer |
|---|---|---|
| `GET /v1/hello` | | `{"app":"shear-privacy-vpn","api":1}` |
| `GET /v1/status` | | status |
| `POST /v1/connect` | `{"country":"FI","killSwitch":false}` | status |
| `POST /v1/disconnect` | `{}` | status |

Status: `{"state":"off|connecting|on|lost|error","country":"FI","label":"Finland",
"killSwitch":bool,"connectedFor":seconds,"error":null|text,"dns":"off|tunnel only",
"ipv6":"off|blocked"}`. 401 without the right code, 403 on a wrong Host.
