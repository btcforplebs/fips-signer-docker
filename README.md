# fips-signer-docker

A NIP-46 signer that works only over FIPS. It runs as one Docker container with a web GUI, and it uses no relays.

- **No relays.** The signer runs its own FIPS node with Nostr discovery turned off. Apps reach it directly at the UDP address in its sign-in link. There is no relay client in this code, so there is nothing to fall back to.
- **Many accounts, many apps.** Each account has its own sign-in link. Each app that pairs with an account gets a trust level:
  - *Sign anything*
  - *Ask for sensitive*: profile, follows, deletions and relay lists need a yes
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

Set `SIGNER_ADVERTISE` in `compose.yml` to the address apps dial: this host's LAN IP and the published UDP port. Then open <http://127.0.0.1:8046> on this machine, choose the admin password, and add an account (paste an nsec, or leave the field empty to make a new key). Open the account's link or QR in the app.

| Variable | Default | |
|---|---|---|
| `SIGNER_ADVERTISE` | none | `host:port` list put in links. With none, there is no link. |
| `SIGNER_UDP_PORT` | 4846 | The FIPS node's UDP port. |
| `SIGNER_UDP_BIND` | every interface | The IP the UDP socket binds. |
| `SIGNER_GUI` | `0.0.0.0:8046` in the image | Where the GUI listens. Publish it on 127.0.0.1 only. |
| `SIGNER_DATA` | `/data` | `vault.json` (sealed keys, apps) and `node.key`. |

Keep the GUI off the network. It has a password, CSRF tokens and a login throttle, but it is a local admin page. The first visitor sets the password.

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
