# fips-signer-docker

> **Beta: test with us.** This signer is new and still changing. Try it with throwaway keys, and tell us what breaks: [open an issue](https://github.com/btcforplebs/fips-signer-docker/issues).

A NIP-46 signer that works only over FIPS. It runs as one Docker container with a web GUI, and it uses no relays.

- **No relays.** The signer runs its own FIPS node with Nostr discovery turned off. Apps reach it directly at the UDP address in its sign-in link. There is no relay client in this code, so there is nothing to fall back to.
- **Many accounts, many apps.** Each account has its own sign-in link. Each app that pairs with an account gets a trust level:
  - *Sign anything*
  - *Posts only, ask the rest*: notes, reposts, reactions, comments, zap requests, gift-wrapped DMs and relay logins sign at once; every other kind (profile, follows, lists, deletions, HTTP/Blossom auth, request to vanish, articles…) needs a yes
  - *Ask every time*

  Requests that need a yes wait in the GUI until you approve or deny them.
- **Works with Nostr Vault today.** The link has the form Clave FIPS uses and NV signs in with:
  `bunker://<account>?fips=<node-npub>&fips_addr=<host:port>&secret=<one-time>`
- **Keys.**
  - Account nsecs are sealed on disk with XChaCha20-Poly1305 under an Argon2id key derived from the admin password.
  - After a restart the signer is **locked** until someone logs in, and nothing is signed while it's locked.
  - The FIPS node has its own key (`node.key`). It is never an account key: the signer refuses to start if the two match.
  - The node only carries NIP-46 messages that are already encrypted end to end.
- **The door answers only the app that proved itself.** An answer goes only to the connection that sent a fresh, signed request from that app. Requests are refused if they are:
  - not kind 24133
  - for an account that isn't held here
  - stale or replayed
  - one too many in flight (8 per connection)
- **No privileges.** The FIPS engine is Nostr Vault's (`nvfips`) and runs in userspace. There is no TUN device and no NET_ADMIN. The container runs as a normal user with every capability dropped and a read-only root.

## Run it

```sh
docker compose up -d --build
```

Set `SIGNER_ADVERTISE` in `compose.yml` to the address apps dial: this host's LAN IP and the published UDP port. Then open <http://127.0.0.1:8046> on this machine. Setting the admin password needs the one-time **setup token** the signer prints to its log (`docker compose logs signer | grep "setup token"`). Add an account (paste an nsec, or leave the field empty to make a new key) and open its link or QR in the app. "Back up key" shows an account's nsec after you type the password again; removing an account needs the word `delete`.

| Variable | Default | |
|---|---|---|
| `SIGNER_ADVERTISE` | none | `host:port` list put in links. With none, there is no link. |
| `SIGNER_UDP_PORT` | 4846 | The FIPS node's UDP port. |
| `SIGNER_UDP_BIND` | every interface | The IP the UDP socket binds. |
| `SIGNER_GUI` | `0.0.0.0:8046` in the image | Where the GUI listens. Publish it on 127.0.0.1 only. |
| `SIGNER_GUI_HOSTS` | none | Extra `Host` values the GUI answers (`name:port`). Loopback names always work; any other name gets 421, which stops DNS rebinding. |
| `SIGNER_DATA` | `/data` | `vault.json` (sealed keys, apps) and `node.key`. |

Keep the GUI off the network: it is a local admin page. It checks `Host` and `Origin` on every request, needs the setup token once, puts a CSRF token on every form, and runs at most one password check at a time (5 wrong tries a minute, counted before the check). That throttle is shared, so a local process that floods wrong passwords can delay your login after a restart.

**Not done: binding an app to its mesh node.** The door sees only the engine's loopback splice, not which FIPS node a connection came from. Until that exists, **any node holding a stolen app key can drive that app's session**, as with any NIP-46 signer on a relay. The real fix is in the engine: `nvfips`'s export should hand the door the peer's node npub (a first line on the loopback splice, or a per-connection header). The door can then bind each app key to the node that first paired it and refuse it from any other.

**Connection flooding.** The door has 64 places, 16 of them for connections that have not yet shown a paired app. When those are full, a random unproven connection is closed to make room. An attacker dialing fast enough (Tron measured about 16,700 dials/s on loopback, against an app with a ~1 ms round trip) can still keep a reconnecting app from getting a place on most tries; over the mesh the break point is roughly 16 ÷ the app's two round trips. A per-node cap would end this, and it needs the same engine change as above.

**Address order.** Nostr Vault dials the link's first `fips_addr` and doesn't move on while that attempt is still pending. Put the address most apps can reach first.

## The proof rig

`proof/compose.yml` puts the signer on an `internal` Docker network, which has no route out. Two socat forwarders publish only UDP 47946 (FIPS) and TCP 8746 (GUI) on 127.0.0.1. It was checked on 2026-12-16 with Mac Docker:

- **Egress:** TCP out from the signer's network is refused, and DNS returns SERVFAIL.
- **Nostr Vault Android** (master 0d8f314f2) on an emulator whose egress allowed only UDP to the signer: it signed in with both accounts (one through setup, one through Add Account → bunker link) and signed notes. A deletion waited in the GUI; it was approved once and denied once.
- **Nostr Vault's go-nostr `BunkerClient`** on the host, through `signer_ingress`: it paired with both accounts and signed for each.
- **Spy:** a connection subscribed to an app's answers without proving it was that app. It heard 0 answers while that app was signed for and denied.

## Develop

```sh
cargo test                                   # vault, NIP-46 rules, door end to end
cargo run --example mesh_client -- '<link>' connect get_public_key sign:hello
```

`mesh_client` starts its own FIPS engine with Nostr off and reaches the signer the way Nostr Vault does.
