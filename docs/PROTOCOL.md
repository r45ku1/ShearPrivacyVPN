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
| 4 | PING | same layout; empty from the client, an 8-byte challenge from the node (roaming) |
| 5 | PONG | same layout; empty from the node, the challenge echoed from the client |
| 6 | BYE | same layout, empty payload (client to node: forget this session) |
| 7 | COOKIE | cookie(16), nothing after (node to client) |
| 8 | HELLO_COOKIE | cookie(16) then a whole CLIENT_HELLO frame (client to node) |
| 9 | BILL_INFO | session layout, sealed JSON (node to client; see BILLING.md) |
| 10 | CREDIT_USE | session layout, sealed JSON (client to node) |
| 11 | RECEIPT | session layout, sealed JSON (client to node) |
| 12 | CREDIT | session layout, sealed JSON (node to client) |
| 13 | BUSY | cookie(16) u16 wait_ms, nothing after (node to client) |

## Cookie

A bare CLIENT_HELLO costs the node one HMAC and gets only a COOKIE back (21 bytes), with no
state kept. Only a type-1 frame at least as long as the smallest possible hello (901 bytes)
gets one, so the answer is always far smaller than what was sent and the node is no
amplifier; and the node sends at most 200 cookies a second in all. The client sends the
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

The client sends a hello again after 1 s without an answer, so one lost datagram costs a
second, not the whole hello timeout. It takes the first COOKIE only: a cookie is good for
longer than one hello, and a second one (perhaps from somebody else) never replaces it. While a session is unconfirmed the node answers the
same HELLO_COOKIE from the same address with the same SERVER_HELLO, without counting it
against the limits again. A HELLO_COOKIE the hello limits refuse gets BUSY: the cookie it
carried and how long until a slot frees (5 s when the node is full). The client waits that
long, at most 10 s, if the cookie is its own, and then tries again.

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

A frame that does not open changes nothing. A frame that opens from a new address does
not move the session there by itself (a frame seen on the way could be sent again from
anywhere): the node sends a PING with 8 random bytes to the new address, at most once a
second, and moves the session's return address only when a PONG echoing them comes back
from it. Until then the old address keeps the downlink. The node:

- answers PING with PONG, to the address the PING came from; while the session has a
  credit, a CREDIT meter goes with it, to the session's address (BILLING.md);
- forgets the session on BYE or after 180 s without a frame (10 s while it is
  unconfirmed); a session that has not paid is forgotten after 180 s without DATA, however
  often it pings;
- holds at most 4 sessions per source address and 250 in all; when full, the oldest
  unpaid session that has moved no DATA for 30 s gives way to a new one (only when an
  address could be given to it, and never one whose receipt waits for the chain or whose payment is confirming);
- writes a DATA payload to its tunnel only when the packet's source is the session's
  address and its destination is a global unicast address that is not one of the host's
  own, or the gateway on UDP or TCP port 53 (no client can reach another client, the
  host itself, the host's networks or the cloud's metadata service);
- limits hellos (4 per 10 s per source, 20 per second in all, at most 4096 sources
  tracked);
- answers DNS only from addresses inside the tunnel, at most 16 queries in flight per
  client (512 in all) and 4 TCP connections per client (32 in all); a TCP connection
  is only dialled upstream once its whole query is in. The resolver it forwards to may
  cache answers, as resolvers do; the node itself keeps none;
- reads its tunnel without blocking, at most 64 packets a round, so a busy tunnel never
  starves the socket, nor the socket the tunnel.

The client sends PING every 10 s and treats 35 s without an opened frame as a lost link.
It answers a PING from the node with a PONG carrying the same payload.

## The tunnel

The node gives `10.77.0.0/24`: gateway `10.77.0.1` (also the resolver, UDP and TCP 53),
clients from `10.77.0.2`. Clients route `0.0.0.0/1` and `128.0.0.0/1` into the tunnel,
send all DNS to the gateway, and block while connected: DNS (53, 853) elsewhere, DNS over
HTTPS (443) to the well-known public resolvers outside the tunnel, mDNS (5353) and LLMNR
(5355), and all IPv6 but link-local. On Windows "outside the tunnel" means any local
address but the tunnel's own, and the engine refuses to connect while another interface
holds a `10.77.0.x` address. With the kill switch, nothing else leaves outside the tunnel
but the RPT port to the node.

## Control API (engine and app, loopback only), api 2

`http://127.0.0.1:47830`. Any local program can listen on that port while the app is not
running, so neither side trusts the other on the port alone: both prove that they hold the
pairing code, and the code itself never crosses the socket.

The pairing code is 24 characters from `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`, shown in
groups of four; dashes and case are ignored. Both sides derive one key from it:

```
K = HMAC-SHA256(key = the code, normalised, as ASCII, msg = "spv control v2")
```

Every call but hello carries `X-Spv-Auth: <t>.<n>.<m>`:

- `t`: the caller's clock, whole Unix seconds, in decimal;
- `n`: 16 random bytes, 32 lower-case hex digits, never used twice;
- `m`: `HMAC-SHA256(K, "req\n" || method || "\n" || path || "\n" || t || "\n" || n || "\n" || body)`, 64 lower-case hex digits.

The engine answers 401 to a missing or wrong `m`, a `t` more than 60 s from its own clock,
or an `n` it has seen in the last 120 s (it keeps at most 4096; 503 when they are all in
the window). Every answer to a call that passed carries
`X-Spv-Proof: HMAC-SHA256(K, "res\n" || n || "\n" || status code || "\n" || body)` in hex, and a
caller takes nothing from an answer whose proof does not check: not a status, not a bill,
not a receipt's answer. So only the app can tell the wallet what to pay, and a stranger on
the port learns nothing but that a call was made.

A field that is a bearer secret is sealed with a keystream from `K` and the call's `n`:

```
S(label, len) = first len bytes of HMAC-SHA256(K, "seal\n" || label || "\n" || n || "\n" || i) for i = 0, 1, ...
sealed field  = hex(field XOR S(label, len(field)))
```

`/v1/credit` seals `credit` (label `credit`, 32 bytes); `/v1/receipt` seals `rho` (label
`rho`, 48) and `r` (label `r`, 32), the opening that would let anyone redeem the payment;
`/v1/code` seals `code` (label `code`, the 24 letters of the new pairing code, normalised).

There must be exactly one Host header, `127.0.0.1:47830` or `localhost:47830`, at most
one of every other header the API reads, and no Origin header (a browser's request is
refused with 403). POST bodies are `application/json` in UTF-8, at most 4096 bytes. There
is no CORS and no OPTIONS; any other method gets 405. A connection is closed 5 s after it
was accepted unless its request is in by then, and at most 2 s after its answer; at most 4
are served at once (a fifth is closed unanswered).

| call | body | answer |
|---|---|---|
| `GET /v1/hello` | | `{"app":"shear-privacy-vpn","api":2}`, no auth and no proof: it says only that something answers |
| `GET /v1/status` | | status |
| `POST /v1/connect` | `{"country":"FI","killSwitch":false}` | status |
| `POST /v1/disconnect` | `{}` | status |
| `POST /v1/quit` (desktop) | `{}` | status, then the engine stops |
| `POST /v1/code` (desktop) | `{"code":<sealed>}` | `{"ok":true}`, proved with the old code; from the next call on only the new code opens the engine, and the tunnel is left as it is. 400 on a code that is not 24 letters of the alphabet. 409 `code_file` unless the app's pairing file (the engine's `--pairing-file`) already holds the new code: knowing the code is not enough to set another, so a program that holds it cannot lock the app out of its engine. The file is read through no link and only up to 256 bytes. Before a renew the app keeps the old code in `pairing-code.prev`, then writes the new code to the file (each write whole, by a rename), so the two files hold both codes from then on. It says the new code is taken only when the engine proves it: its answer, or a proved status with the new code when the answer was not seen. An engine too busy to answer is asked again for a while; a failed hello or a refused connection proves nothing. Otherwise the old code goes back in the file and the new one stays in `pairing-code.prev`. A second renew is refused ("restart the app first") while `pairing-code.prev` holds a code, so at most two codes are ever on disk. A start whose code is refused tries each code in `pairing-code.prev`. If the engine proves one, it is never handed the file's code (what proves an old code may be what it leaked to): it is asked to quit with that code, and a fresh engine (one UAC or pkexec prompt) reads the file. The tunnel, if one was up, goes down with it, and the app says so. `pairing-code.prev` goes once the engine proves the file's code. A renew restarts nothing. On Android the app swaps the code itself. |
| `POST /v1/credit` | `{"credit":<sealed>,"consentedRate":<rho>?}` | `{"billing":…}` |
| `POST /v1/receipt` | `{"creditId","value","rho":<sealed>,"r":<sealed>}` | `{"state","bytesLeft","reason"}` |

Status: `{"state":"off|connecting|on|lost|error","country":"FI","label":"ShearVPN",
"killSwitch":bool,"connectedFor":seconds,"error":null|text,"dns":"off|tunnel only",
"ipv6":"off|blocked","billing":null|{…}}` (the bill: see BILLING.md). 403 on a wrong Host.
