# Billing: pay per GiB from Continuum, with no account

Status: released in Shear Privacy VPN 1.0.0 (22 December 2026), in the node, both engines, the app and the vort1 vortice. The wallet path (below) came with 1.0.1, in the node only: the apps need no update for it.

## The terms

- Traffic through the tunnel costs a rate per GiB. The launch rate is 0.01 SHE per GiB.
- The node advertises the rate, so it can change later without breaking installed apps.
- Continuum's vort1 vortice:
  - shows the rate;
  - lets the user set a monthly cap;
  - asks for consent again whenever the rate rises.
- Access needs three things in Continuum: vort1 added, its usage agreed to, and the link code entered. The link code is the app's existing pairing code.
- Payments come automatically from the user's Spendable balance and land at the operator's pay code.
- Proof of payment is a **receipt opening**. The wallet hands the node the opening of the note it paid. The node checks it against the chain and then credits traffic. The node holds no viewing key.
- Auto-pay buys **10 GiB top-ups**: 0.10 SHE at the launch rate.
  - A top-up happens when credit runs low.
  - It never takes the month past the user's cap.
  - Unused GiB carry over.
  - Why 10 GiB: one spend is a transaction of about 360 KB, and its proof takes about 0.85 GB to make.
- The pay code, the server's addresses and every key live only in the node's runtime config. None of them is in this repo, a release pack or any public file.

## Privacy

Privacy stays the rule, as everywhere else in this repo.

- The node never learns who pays. A Shear payment is shielded. The receipt opening shows the node only one output: its value, the operator's own owner tag, `rho` and the blind. It shows no input, no sender address and no other output.
- **Credit is a bearer token.** The wallet makes a random 32-byte credit secret. A receipt carries only the secret's hash. A session uses a credit by showing the node the secret itself, inside the encrypted session; the node checks it against the hash and keeps the secret in memory for that session only, never on disk. The node keeps, on disk and readable by the node's own user (and root) only:
  - each credit's hash and the bytes it has left;
  - the commitments already redeemed, with the height of the block each was in, so one payment cannot be claimed twice (pruned once older than `keepBlocks`, by which time no receipt for them can be checked any more);
  - the height below which payments were pruned. It only ever rises, and no payment below it is counted, whatever tip the chain view answers with, so a pruned payment never counts twice.

  The node keeps no address, no time, no session history and no traffic log. Which credit a session uses, and its byte counter, live in memory only and go with the session. Leave the credit store out of host backups: a copy of it outlives the credits it holds.

  What is written, and nothing else:
  - by the node, under `/var/lib/shear-privacy-vpn/`: the credit store, `credit.json` (written to a temporary file beside it, synced, then renamed over it), and, at its first start, its own key, `node_elgamal.key`;
  - by `spv-node-net`, while the node runs, under `/run/shear-privacy-vpn/`: one word saying which firewall it set up, and the host's earlier `ip_forward` setting. `spv-node-net down` puts that setting back and removes both.
- Continuum keeps the credit secret, and the app is handed it through the loopback API, sealed with a key made from the pairing code (docs/PROTOCOL.md). Off the user's devices it goes only inside the encrypted session, to the node. Several devices can share one credit.
- **Sessions that use one credit can be linked.** The node sees which sessions present the same credit, so it can tell that they belong to one payer, though not who that payer is: the payments are shielded and no account exists. A fresh device key per connection still keeps connections apart on the wire. This is what a bearer credit costs; a user who wants two activities kept apart can keep them on two wallets.
- The pay code reaches the app inside the authenticated session, so a network listener cannot swap it.
- Redeemed commitments are already public on chain. Holding them tells the operator only that "this payment bought VPN credit", which the operator, as the payee, knows anyway.

## Wire (inside the session, sealed like DATA)

The new session message types are below. Their payloads are canonical JSON with sorted keys and bounded sizes.

| Type | Name | Direction | Payload |
|---|---|---|---|
| 0x09 | BILL_INFO | node → client | `{"v":1,"part":<i>,"parts":<n>,"code":<piece of the pay code>,"rate":<rho per GiB>,"grace":<bytes>,"minConf":<n>}` |
| 0x0A | CREDIT_USE | client → node | `{"v":1,"credit":<32-byte secret, hex>}` |
| 0x0B | RECEIPT | client → node | `{"v":1,"creditId":<sha384(secret) hex>,"value":<rho>,"rho":<hex48>,"r":<hex32>,"tag":<hex8>?}` |
| 0x0C | CREDIT | node → client | `{"v":1,"state":"none"\|"pending"\|"ok"\|"empty"\|"rejected","bytesLeft":<n>,"reason":<str?>,"re":"use"\|"receipt"\|"meter"?,"creditId":<hex48>?,"tag":<hex8>?}` |

A payload is at most 1200 bytes. A pay code is about 3,800 characters, so BILL_INFO comes in
parts of at most 1000 characters of `code` each (four for a Shear pay code), every part
carrying the same rate, grace and minConf. The client joins them once it has all `parts`,
checks the joined code is a valid `she` pay code, and refuses parts that disagree.
`re` says what a CREDIT answers: a CREDIT_USE, a RECEIPT, or the meter. An answer to a
CREDIT_USE, and every meter, names the credit it is about (`creditId`), so a client never
takes an answer about the credit it held before for the one it holds now. An answer to a
RECEIPT carries the receipt's own random `tag`, so a late answer is never taken for the
next receipt's.

How they are used:
- The node sends BILL_INFO straight after SERVER_HELLO, and again after each CREDIT_USE.
- The client sends CREDIT_USE alongside its PINGs until the node answers it (at most twelve times a session), and again when it is handed a different credit; the same credit, already answered, is not sent again.
- The node sends the bill again in answer to a CREDIT_USE at most three times a session, and only to the address the session came from, so a forged source cannot turn it into a flood. It answers at most sixteen CREDIT_USEs a session.
- **The meter.** While a session has a credit, the node sends its state (`re` `meter`) with every PONG, so the app sees the credit fall and the wallet tops up before it runs out. When the credit cannot cover a packet the meter says `empty`.
- Until this session's node has answered for the credit the app holds, the app's status says so (`known: false`) and its state and bytes left mean nothing; a new session starts with no bill and no state until its own node's have come.
- A client that does not know the types keeps working until the grace allowance runs out. After that, the node sends CREDIT `empty` and forwards nothing more for that session but what the wallet path allows (below).
- RECEIPT checks run in this order:
  1. A payload that does not parse is `rejected` `malformed`.
  2. At most one receipt a second per session; a faster one is `pending` `busy`. Chain lookups run off the packet loop, on one worker, so a slow chain view never stalls the tunnel; at most eight sessions wait on one commitment, a ninth is `pending` `busy`.
  3. Recompute `cm = H(0x05, value_le8 ‖ SHE_ASSET ‖ addr ‖ rho ‖ r)`, where `addr` is the owner tag read from the pay code's bytes 1..49. A commitment already redeemed answers `ok` `redeemed` and adds nothing.
  4. The value must be at least the rate, else `rejected` `small`.
  5. The commitment must appear as an output in a block (`pending` `unseen` until it does; `pending` `chain` if the chain view cannot be asked) with at least `minConf` confirmations (`pending` `confirming` while it has fewer). A pending receipt can be sent again.
  6. A payment in a block as old as the store's memory of redeemed payments (`keepBlocks`) is `rejected` `old`: the node could no longer tell it had counted it already.
  7. If the store cannot be written, the credit is taken back and the receipt is `pending` `store`; it can be sent again.
- Credit added = `value × 2^30 / rate` bytes, rounded down.
- Metering counts the inner IP packet bytes in both directions.
- Grace is a small allowance, 32 MiB by default, given once an hour per source address (held in memory only, under a keyed tag, at most 4096 sources), not per session, so reconnecting does not renew it. It lets a new user look around before the first top-up. It is not a free tier.
- The ceiling of grace: one address gets at most 32 MiB an hour, however many sessions it opens. Across the node, grace costs at most 4096 × 32 MiB = 128 GiB an hour. When the table holds 4096 addresses that used grace this hour, a new address gets none until an entry's hour is up: nothing is pushed out early, so the ceiling holds however many addresses someone has. An operator who wants less sets a smaller `grace` in the runtime config, down to 0.
- A source address holds at most four sessions. A session that has not paid is closed after a while without DATA, and when the node is full the oldest unpaid session that has been quiet for 30 s gives way to a new one, so seats cannot be held with pings alone. Only a hello that passed the hello limiter and checked makes one give way, only when a tunnel address could be given to it, and never a session whose receipt waits for the chain: one whose lookup is running, or whose payment was found on chain and is confirming (for up to 30 min). A receipt the chain has not seen spares nothing, as anyone could send one.
- A tunnel address that is freed goes to nobody else until the resolver has dropped its pending answers and reset its TCP lookups, and they are closed (if they are not within 2 s, the address waits and is tried again), and until the kernel's connection tracking for it is cleared (so its NAT mappings and flows go too) twice: at once, and again 10 s later, just before it may be given out. Every address is cleared once more when the node starts, before it takes the first session. With a `walletPath`, all but an address's connections to a wallet node is cleared at once; those, and so the address, wait until they are over (below). Addresses never used go first, then the one freed longest ago.
- TCP lookups are accepted at once (none waits in the kernel's queue, out of the resolver's sight). Every one ends with the resolver's socket closed by a reset: once its client has the whole answer and has closed its side (the answer is followed by a FIN, and the close waits for the client's), or at its 10 s deadline, or when its address is freed. So the kernel keeps nothing it could send again later, to whoever has the address by then. A full TCP pool gives way at the expense of whoever holds most of it, as the UDP one does.
- The resolver's shares (pending lookups, TCP lookups) count per source address, not per tunnel address, and a full pool of pending lookups gives way at the expense of whoever holds most of it. On a kernel older than Linux 6.9 the node needs `conntrack` (the conntrack package) and does not start without it.
- Metering spends grace first, then credit. A packet that neither covers is dropped whole, unless it is the wallet path's, and the node says `empty` (re `meter`) at most every 5 s.
- The credit store keeps only `{creditId: bytes left}` and the redeemed commitments, in one file of mode 0600 written atomically and synced, folder included. A spent credit is forgotten. A store that does not parse, or is missing, stops the node from starting rather than losing paid credit: the first start makes it with `--billing-init`, starting at the chain view's synced tip then (only once it has read its whole window; until then the node does not start, and systemd tries again). The tip is this host's Sentinel's: make the store only once that Sentinel has caught up with the network, or give `--billing-floor <height>` with a height the network is known to have passed, and the store never starts below it, so no payment from before the store is ever counted (one made again after a loss counts nothing twice, as long as this host's Sentinel has caught up with the network when it is made; without the chain view no store is made). Put `SPV_BILLING_INIT=--billing-init` (or `SPV_BILLING_INIT=--billing-init --billing-floor <height>`) in `/etc/shear-privacy-vpn/node.env` for that start only, then take it out: an init left there would make a new store by itself after a loss, maybe from a Sentinel that is behind, before anyone checked (`--billing-floor` alone does nothing; the node makes the store as its own user, in the state folder systemd gives it). Never run `--billing-init` by hand as root: a store root owns is one the node cannot write, and it stops.

- `keepBlocks` (default 30000) may not be set below 21000, more than the chain view's window (20000) and one range: a smaller one would refuse payments the chain view still finds.

- **Reorgs.** A payment counted after `minConf` confirmations stays counted if a deeper reorg later drops it from the chain. That is an accepted risk at the operator's cost (a few top-ups at most), as for any merchant that ships after `minConf`; the default `minConf` of 9 makes it rare. The chain view keeps heights, not block hashes: after a reorg deeper than about one range it can still hold an orphaned block's commitments, and payments in the replacing blocks below its re-read point stay `unseen` until it restarts. The same accepted risk; restart the chain view after a deep reorg.
- **One pay code per node.** Each node keeps its own record of redeemed payments. Two nodes that shared a pay code would each count the same payment once, so every node is given its own pay code.

## The wallet path: paying at zero credit

All of a client's traffic goes into the tunnel, its Shear wallet's too. If everything were dropped at zero credit and zero grace, the wallet could not reach a node, could not pay, and the credit would stay at zero. So a node may name, in its runtime billing config, the public wallet nodes such a session still reaches:

```
"walletPath": {"nodes": ["wallet-node.example:443"], "sourceBytesPerHour": 67108864, "sourceBytesPerSec": 524288, "exitBytesPerHour": 4294967296, "sourceConnections": 45, "exitConnections": 120}
```

- `nodes`: one to eight `<name>:<port>`, names only, never an address. The caps and limits may be left out; the values above are their defaults (the least allowed: 1500 bytes for an address's hour, 1 byte a second, 90000 bytes for the exit's hour, 4 and 8 connections). A setting that cannot be used stops the node at start, and systemd then starts it again every few seconds with no word of why (the unit throws the node's output away). So check a changed config before the restart; this starts and changes nothing, names unknown (misspelt) settings, and says where each node was found (as the node's own user, who must be able to read it): `cd /opt/shear-privacy-vpn && runuser -u spv-node -- python3 -s -B -m spv_node --check --billing /etc/shear-privacy-vpn/billing.json`. It needs Linux 6.9 or later: the node clears the kernel's connection tracking itself, with no command that would show on the host which address ended. With no `walletPath` there is no path: everything is dropped at zero credit.
- **What passes**, both ways:
  - TCP between the client and a named node's address, on its named port only;
  - UDP questions to the exit's own resolver for the address (A or AAAA) of a named node, and their answers. A question that carries anything more (another name, another type, a second question, EDNS options, bytes after it) is dropped, so DNS carries no other traffic. DNS over TCP is dropped.
- **Everything else is dropped as before**: other hosts, ports and names, UDP and ICMP to a named node, fragments, packets with IP options, IPv6. What no client may ever reach (the host itself, private networks) stays out of reach, whatever address a name gives.
- **It comes last.** Grace is spent first, then credit; only a packet that neither covers goes on the path. A session with credit pays for its wallet's traffic like any other, and what the path carried is never billed. The node still says `empty`.
- **The caps** count the inner IP packet bytes in both directions:
  - each source address: 512 KiB a second (two seconds' worth at once) and 64 MiB an hour, the hour starting at its first use (a fixed hour, like grace's, so up to twice as much around its edge). They count per address, not per session, so reconnecting renews nothing. Users who share one public address share them, as they share its grace;
  - the whole exit: never more than 4 GiB in any hour, a minute's worth at once. It refills all the time, so a burst holds others back for moments, not for the hour. Someone with many addresses can still crowd the path: a few flat out slow the others a little, sixty-four take nearly all of it for as long as they go on. Paid traffic never uses this cap;
  - at most 4096 addresses an hour; a new one beyond that gets no path until an entry's hour is up.
- **Connections to a wallet node** have a limit, for traffic on grace and on credit as on the path, so that all who use a node share it. It covers TCP to a named node's address and port and nothing else; every other host is as before, and so are metering, credit and receipts.
  - Each source address holds at most 45 at a time, and opens at most 64 at once and 2 a second after that. The exit holds at most 120. Both count what is open to all the nodes together, and its clients' only: what the host itself opens comes on top.
  - Nobody's connection is ever ended to make room for another's: the wallet node would learn from it whose is whose. Instead 30 places are kept back, and an address that holds two or more gets another only while it holds fewer than are free beside those 30. So one address alone gets 45, a second one after it 23, a third 11, and a wallet still gets its two with fifteen addresses before it that all took what they could. With some twenty addresses or more, someone can take every place, and a newcomer waits until one ends.
  - Past the limit a new connection gets no answer, costs no credit, and goes through on a retry once there is room.
  - Measured on 22 December 2026: a wallet holds two; a browser with one of the node's web sites open holds 7, with six in tabs at once 29. A browser with all six and three wallets that keep retrying, behind one address, stay under 45, so an address that is alone there never meets the limit. With others there it can: of browsers that each want 29 the first two get them, the next ones 16, 8 and 4, and the rest of their pages waits for a place; twelve that want 7 all get them.
  - One that was never answered counts for 30 s, an open one until the wallet node closes it, the client ends it with a reset, or it is ended as below.
  - **A quiet one is ended.** One with no packet either way for 10 to 15 minutes, at random for each, is closed at the node with a reset, whether its session goes on or not; the app learns it at its next packet and opens another. (The public wallet node closes quiet web connections after about 75 s and quiet wallet ones after 2 minutes itself, and sends its miners a job with each block.)
  - **What the wallet node learns when a session ends** is what it would learn from a client that is suddenly gone: no answer any more. Nothing is sent to it then. When the node next sends data there or closes the connection, the exit answers with a reset, as a host does for a connection it does not know (and once after the node's own reset, whether the session goes on or not); one it never speaks on ends as a quiet one. Each counts until it is over, so one who comes back at once with many open may wait for some, and so may a wallet that comes back while the exit holds 86 or more, usually about 2 minutes at the public wallet node and at most about 15. The tunnel address waits as long, at most about 15 minutes, and at most 120 of the 253 do, as the exit holds no more connections. When the exit stops it ends every client's, all together.
  - The limit starts once the node's name was first found, seconds after a start. Connections already open then count from their next packet, and so do those open to an address the name moves to; one that finds no place is ended, and its app opens another.
- **Why these values.** Measured on mainnet on 22 December 2026, at height 1959: a fresh restore reads 7.9 MB and sends 0.3 MB; the last 960 blocks were 6 MB of that; an open wallet at the tip moves about 4 KB every 10 s, 1.5 MB an hour. One payment is handed in with about 0.5 MB. So 64 MiB is about ten times 960 blocks and one payment. At the default rate the 8 MB of that restore took 15 s in the end-to-end test. As the chain grows, a restore from the first block may need more than one hour's cap: it goes on when the next hour starts. Measure again when blocks fill up.
- **What else is on that port.** The path is an address and a port. If the wallet node shares them with other services (web sites, a mining pool), those are reached too, within the same caps.
- **Seats.** Packets on the path count as data, so a session on it stays while the wallet catches up and pays. A full node ends, after the idle unpaid sessions, the one that has moved nothing but such packets for longest, if that is at least 30 minutes and no payment of it is confirming.
- **Names** are looked up by the node at start and every minute (every ten seconds while one was never found), off the packet loop, at the resolver the clients' questions go to. An address a name no longer gives stays for an hour, for links that are open and answers that are cached; a lookup that fails keeps that name's last ones. Until a name is first found there is no path to it.
- **What is kept**, in memory only, for each address on the path, under the grace table's keyed tag: when its hour started, the bytes it used, and its rate's state with the time of its last packet. The node deletes it when the hour is up, and does the same with grace. For each open connection to a wallet node, whatever pays for it: the same tag, the tunnel address and port, the time of its last packet, the sequence numbers a reset needs, whether it is open, whether its session ended and after how long a silence it ends, until it is over (at most about 15 minutes after its session) or, once the wallet node closed it, for a minute after its last packet (half a minute when it was reset, or never answered); and for each such address how many new ones it may open, for about half a minute after its last. Nothing is written. The cap of the whole exit is shared, so a client can tell how busy the path is, and by opening all it may how many connections to a wallet node others hold, never who holds them.

## Chain view on the node host

- Nothing on the shielded chain answers "is this commitment in a block". The node host therefore runs a small loopback helper, `spv_node/chain_view.mjs` (Node.js).
- The helper uses Shear's own `crypto/qr` link, wire and scan modules. `deploy/install-shear-copy` copies `crypto/` and `sentinel/` from the operator's Shear checkout to `/opt/shear-privacy-vpn/shear`, owned and writable by root only; the helper loads that copy, and only if root owns every file and folder of it and of every folder above it, and no group or other user can write any (no symlinks). Run it again after updating the checkout. None of that code is copied into this repo.
- It dials the host's Sentinel wallet service (`hello`, `getScan`), and only on the loopback address, and only when every socket listening on that port is root's, checked before every dial: no other local user can stand in for the Sentinel. It keeps, in memory only, a map from output commitment to block height for a recent window, plus the tip. A range with a block missing stops the read before the gap, so the tip never passes a block it did not read.
- It answers one question on a Unix socket that only its own user and the node's group can open: `{"cm":hex} → {"height":h|null,"tip":t,"ready":r,"synced":s}`. `ready` is true once a whole sync has read its window; `synced` is the highest tip a whole sync reached, never lowered (the tip itself dips while a resync reads a range again).
- It runs as its own system user, `spv-chain`, with no capabilities and no write access anywhere; systemd hands it its config and the Sentinel's genesis pay file (`LoadCredential`), which stay readable by root only.
- The node runs as its own system user too, `spv-node`, never root, with only CAP_NET_BIND_SERVICE (its resolver on port 53) and CAP_NET_ADMIN (to clear connection tracking). `spv-node-net` makes the TUN for that user. Its billing config and pay code file are owned by root, group `spv-node`, mode 0640, in folders only root owns and may write: the node refuses them otherwise (a file or folder its own user owns too, so a node that was taken over cannot leave a pay code of its own for the next start), and refuses either one behind a link.

Setting up a node host, once (as root):

```
useradd --system --no-create-home --shell /usr/sbin/nologin spv-node
useradd --system --no-create-home --shell /usr/sbin/nologin spv-chain
chown root:spv-node /etc/shear-privacy-vpn/billing.json /etc/shear-privacy-vpn/pay.txt
chmod 0640 /etc/shear-privacy-vpn/billing.json /etc/shear-privacy-vpn/pay.txt
```
- The VPN node asks it only when a RECEIPT arrives.

## The app and the engine

- `/v1/status` gains:

  ```
  "billing": {"rate": rho, "payCode": "she1…", "minConf": n, "grace": bytes, "state": …, "bytesLeft": n, "credit": bool, "creditId": hex?, "known": bool, "rateChanged": bool}
  ```

  It is null until a whole BILL_INFO has arrived. `rateChanged` is true when the node's rate is above the rate Continuum consented to.

  `creditId` is the hash of the credit the engine holds (never the secret), and `known` says whether this session's node has answered for it.

- New loopback routes, both signed with the pairing code (docs/PROTOCOL.md):
  - `POST /v1/credit {"credit":<sealed>, "consentedRate":rho?}` sets the bearer credit the engine presents, and the rate the user agreed to. It is kept only in memory, and Continuum sends it again whenever the status shows another `creditId`, or `credit: false`.
  - `POST /v1/receipt {"creditId","value","rho":<sealed>,"r":<sealed>}` forwards a receipt to the node and returns its CREDIT answer (`{"state","bytesLeft","reason"}`), waiting up to 4 s; with no tunnel it is `pending` `offline`.
  - Continuum takes nothing from an answer whose proof does not check: no pay code, no state, no receipt's answer.
- The app shows the rate and the GiB left. It never spends: only Continuum spends.

## vort1 in Continuum

The vortice keeps all of this state in Continuum's wallet file, sealed with the rest of the wallet by its password:
- the consented rate, and the payee it was agreed for;
- the monthly cap;
- this month's spend;
- the credit secret;
- a payment handed in but not yet counted by the node (its opening), if any;
- a short history (the last 8) of openings the node refused or the user forgot, so a paid opening is never lost unseen.

Its rules:
- **The node's word only.** It acts only on the app's status, proved with the pairing code, and only when that status is the node's answer, this session, about this wallet's own credit (`known`, and `creditId` is its hash). When the app holds no credit or another one (it restarted, or another wallet is paired with it), the vortice hands it this wallet's credit and does nothing more until a status shows the node has answered.
- **Consent.** The first use shows the rate, the payee's pay code (its start and end) and the cap. Nothing is paid until the user agrees. If the advertised rate is ever above the consented rate, auto-pay stops until the user agrees again. A lower rate needs no new consent. Consent is to one payee: a node that advertises another pay code needs the user's agreement again.
- **Top-up.** It happens when `bytesLeft < 2 GiB`, or when the state is `none` or `empty`, and only if `spentThisMonth + 10 × rate ≤ cap` and the Spendable balance covers that plus the levy. Top-ups are at least ten minutes apart, and after one the vortice waits until the app shows that credit in use before it buys another. The vortice then:
  1. builds and proves one spend to the pay code from Spendable, with the default levy;
  2. reads the opening from the spend as built and checks that it is the payee's note and recomputes the spend's first commitment; checks consent and the cap again, in the month it is then; then saves the spend and the opening;
  3. hands the spend in;
  4. sends the opening to the app with `POST /v1/receipt`.

  Because the payment is saved before it is handed in, it is never made twice, and Stop or a lower cap during the proof stops it. The opening is sent again (at most every 30 s) until the node answers `ok` or `rejected`; nothing more is bought meanwhile. A hand-in that fails or times out is treated as perhaps paid and kept; only a hand-in the node refused, or one with no node to take it, is taken back. A refusal is told in the wallet's own words: the node never writes the text. A receipt the node has not counted after an hour can be forgotten by the user. A `rejected` receipt turns auto-pay off until the user agrees again.
- **One payer.** One biller per wallet does the paying, one round at a time, so a second tab or a rebuild cannot pay again. Across processes, only the one that holds the wallet file's Privacy VPN lock pays or changes the plan; it starts from the plan on disk, and another window on the same wallet says so and changes nothing. A save changes the wallet's state only once it is on disk. In Continuum 11.2.x it runs while the Privacy VPN tab is open; from Continuum 11.3.0 it runs while the wallet is open, whichever tab is shown, for a wallet with the vortice, a saved pairing code and auto-pay agreed (on a phone only while the wallet app itself runs). The app and the node need no change for that: they take a receipt whenever it comes.
- **Months.** A month is the calendar month in the user's local time; a clock set back never starts an earlier month again, and a time saved ahead of the clock is brought back to now. A cap is at most 1,000,000 SHE a month.
- **Damage.** A plan that does not read fails closed: no consent, a spend that does not read counts as the whole cap, and a damaged credit secret becomes a new credit with the counts and the pending payment kept.
- **Cap reached.** Auto-pay waits. The vortice says so plainly and never pays past the cap.

## Tests, red first

- **Node:**
  - opening to commitment (vectors from `qr_wallet_core.json`);
  - owner tag from a pay code;
  - a receipt that is too small, redeemed twice, the wrong payee, or not yet confirmed;
  - credit maths;
  - metering, and stopping at empty;
  - grace;
  - the wallet path: what it reaches and what it does not, its caps, and that grace, credit and metering are unchanged (`tests/test_wallet_path.py`; end to end with the real node process, `tests/e2e_wallet_path.py`);
  - BILL_INFO on hello and when the rate changes;
  - the credit store survives a restart.
- **Engine and app:** the new frames, the routes and the status fields (Python and Kotlin both).
- **vort1:** the consent gate, re-consent on a rate rise, the monthly cap, the top-up trigger, the month rollover, and that no spend happens without consent.
- **Live:** on testnet, one top-up end to end against the ShearVPN node. Credit arrives once the payment reaches `minConf`.
