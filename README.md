<p align="center">
  <img src="docs/logo.png" alt="Wallet Connect module logo" width="160">
</p>
<h1 align="center">Wallet Connect module</h1>

A wallet service for [Bitcoin Commons](https://thebitcoincommons.org/) (BLVM) nodes, started and supervised by the
Commons Node View console as its Wallet Connect module. It is made for Sparrow, Electrum, BlueWallet, Nunchuk and other
Electrum-protocol wallets: they read their balances and history from your own node, and send transactions through it. It
never touches your keys.

> **Status: work in progress.** No build is posted yet: there is no release and no binary to download. To try it you
> have to build it from source (see [Build from source](#build-from-source)). The console screens shown below are from
> a development version of the console that is not published; the current console release (0.2.3) does not have them.
> It has been tested on Testnet4 only.

> Naming: the service program and the Rust crate are called `blvm-wallet-gateway`; in the console the module is called
> **Wallet Connect**. This project is not related to, and does not use, the WalletConnect protocol or network that
> links wallets to dApps.

## What it does, and what it never does

Wallets such as Sparrow and Electrum do not read the chain themselves. They ask a server for the history of their
addresses. This module is that server, and it runs next to your own node, so your wallet no longer has to ask a public
server which addresses it owns.

- It reads blocks, the mempool and fee estimates from your node and answers wallet questions about them.
- It sends a transaction that a wallet hands it to your node (`sendrawtransaction`), once, and never repeats it by
  itself.
- It **has no keys**. It never creates a wallet, and it never holds private keys, seeds or signing code. Keys stay in
  the wallet app.
- The status file never holds addresses, script hashes, transaction ids, client addresses or credentials. The log
  shows where a client connects from (`device`, `lan` or `other`) and the name the wallet gives itself, never its
  address.

## Screenshots

The screenshots show the console (Commons Node View, [`BTCDecoded/blvm-ui`](https://github.com/BTCDecoded/blvm-ui),
development version, not in a release) with its demo data: host 192.168.1.23, port 50001, Testnet4. Nothing here is a
real node, wallet or address.

**Connect: scan the QR code in BlueWallet to use your own node.**

![Wallet Connect page, Connect, BlueWallet tab with QR code and steps](docs/screenshots/wallets-connect-bluewallet.png)

**Connect: Sparrow, with host, port and "SSL off" ready to copy.**

![Wallet Connect page, Connect, Sparrow tab](docs/screenshots/wallets-connect-sparrow.png)

**Connect: Electrum, with the server line and QR code.**

![Wallet Connect page, Connect, Electrum tab](docs/screenshots/wallets-connect-electrum.png)

**Access: choose who may connect, this device or your home network.**

![Wallet Connect page, Access section](docs/screenshots/wallets-access.png)

**Connected: the wallets that are connected to your node right now.**

![Wallet Connect page, Connected section with two wallets](docs/screenshots/wallets-connected.png)

**While the index builds, the page says so and wallets connect when it is done.**

![Wallet Connect page, Connect section while the index is at 37%](docs/screenshots/wallets-index-building.png)

**Settings, Modules: Wallet Connect is a module you can switch on, open or remove.**

![The Wallet Connect tile in Settings, Modules](docs/screenshots/zoom-settings-wallets-tile.png)

**Close-up: the QR tile.**

<img src="docs/screenshots/zoom-qr-tile.png" alt="The QR tile: Scan in the BlueWallet app" width="260">

**On a phone.**

<img src="docs/screenshots/phone-wallets-connect.png" alt="Wallet Connect page, Connect on a phone" width="320">

## How it works

One service program, started and supervised by the console, runs next to the node:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/wallet-connect-how-it-works-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/diagrams/wallet-connect-how-it-works-light.png">
  <img alt="Diagram: a wallet app (Sparrow, Electrum, BlueWallet or Nunchuk) talks to blvm-wallet-gateway, the Wallet Connect module, over the Electrum protocol on plain TCP, default port 50001. The gateway talks to the node (Bitcoin Commons, BLVM) over JSON-RPC on plain HTTP, and keeps an address index in a RocksDB database in its data folder. Keys stay in the wallet." src="docs/diagrams/wallet-connect-how-it-works-dark.png" width="980">
</picture>

- It reads blocks from the node over its normal JSON-RPC (plain HTTP), and keeps its own compact address index in a
  RocksDB database in its data folder.
- It serves the Electrum protocol (version 1.4) over plain TCP on one port. The default port is 50001. SSL is off.
- It needs a node that **keeps all blocks** (no pruning). When a wallet asks about an address, the index tells it which
  blocks to read, and it reads them from the node. A pruned node cannot answer.
- It opens its port only when the index has reached the node's best block and the node is not syncing, which means the
  node's header count is at most 6 above its block count and its best block is less than 6 hours old. Until then the
  port stays closed.
- An open port closes again in two cases. The node syncs again: its header count is more than 12 above its block
  count on two checks in a row, the checks being at least 30 seconds apart. Or the node falls behind the index: its
  best block is more than 3 blocks below the index tip (closes at once), or below it by any amount for 3 rounds in a
  row. A long gap between blocks never closes an open port. With `serve_during_node_sync = true` the header-count and
  best-block-age checks are skipped, for opening and for closing; the node-behind rule still applies.
- Unconfirmed transactions are kept in memory only, so a restart cannot show a transaction that is gone.

The Electrum index entry next to Wallet Connect in the console is this service's own address index; the console gives
it a separate page for build progress, size on disk and the rebuild button. It is not a separate program.

Measured on Testnet4 on 2026-11-12, on an ARM Linux machine: a full index of 124 378 blocks took about 27 minutes,
the index took 591 MB on disk, and the process held about 165 MB of memory at the end of the build. These are
Testnet4 numbers. Mainnet has not been tried.

### The index

The index is compact, in the style of electrs. The database holds only small rows: a header per height, "a script was
paid at this height", "an outpoint was spent at this height" and "a transaction is in the block at this height". It
stores no scripts, values or full hashes. The details are read back from the node's blocks when a wallet asks, and
checked there against the full script hash. Rows of blocks that a reorganization dropped may stay. They are only false
candidates and the check removes them.

A data folder in another format is refused at start, and so is a damaged one ("index folder is damaged, rebuild the
index"). The status shows `error` with the reason, and nothing is deleted. To rebuild: stop the service, delete
`data_dir/index`, start it again.

### Limits

- A script hash may have at most 20 000 history entries (confirmed plus unconfirmed) and may have been paid at no more
  than 5000 heights. Above that, `get_history`, `get_mempool`, `listunspent`, `get_balance` and `subscribe` answer
  "history too large".
- A batch holds at most 100 requests. A connection holds at most 20 000 subscriptions. `max_clients` (default 32)
  limits the connections. An idle connection is closed after 10 minutes.
- A reorganization deeper than 1000 blocks, or an index that no longer matches the node, is a fatal error: the service
  sets `state` to `error`, closes the port and stops serving; rebuild the index.

## Supported Electrum methods

Protocol version 1.4 only. A client that offers a range without 1.4 is refused.

| Group | Methods |
|---|---|
| Server | `server.version`, `server.banner`, `server.donation_address`, `server.ping`, `server.features`, `server.peers.subscribe`, `server.add_peer` |
| Headers | `blockchain.headers.subscribe`, `blockchain.block.header`, `blockchain.block.headers` |
| Fees | `blockchain.estimatefee`, `blockchain.relayfee`, `mempool.get_fee_histogram` |
| Addresses | `blockchain.scripthash.get_history`, `.get_mempool`, `.get_balance`, `.listunspent`, `.subscribe`, `.unsubscribe` |
| Transactions | `blockchain.transaction.get`, `.broadcast`, `.get_merkle`, `.id_from_pos` |

Some of them are stubs: `server.donation_address` answers an empty string, `server.peers.subscribe` an empty list,
`server.add_peer` answers false and `mempool.get_fee_histogram` an empty list. `blockchain.relayfee` answers a fixed
0.00001 BTC/kB and is not read from the node. `blockchain.transaction.get` returns the raw hex only; the verbose form
is refused.

## Configuration

The console writes the config file. By hand, it is a TOML file that is read once at start, so restart the service to
change it:

```toml
network = "testnet4"
data_dir = "/var/lib/gateway"              # the index database is in data_dir/index
status_file = "/var/lib/gateway/status.json"

[node]
rpc_url = "http://127.0.0.1:48332"         # plain HTTP only, no user:password@ in the URL
rpc_cookie_file = "<node data>/.cookie"    # or rpc_user and rpc_password
# rpc_rate = 5                             # RPC token units per second, 0.1 to 5000 (default 5)

[electrum]
listen = "0.0.0.0:50001"                   # default 127.0.0.1:50001
scope = "lan"                              # device | lan | anywhere (default lan)
max_clients = 32
# serve_during_node_sync = false           # true: serve wallets while the node is still syncing (for testing)

[index]
# cache_mb = 128                           # database cache in MiB, 8 to 4096
# block_cache_mb = 64                      # raw blocks kept in memory for wallet questions, 4 to 4096
```

`scope` decides which peers may connect, by their address: `device` is this computer only, `lan` adds private
(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), link-local and 100.64.0.0/10 addresses and the IPv6 unique-local and
link-local ranges, `anywhere` allows every address. It does not change which address the port is bound to (`listen`).

Run it in the foreground (logs go to stderr, SIGTERM or Ctrl-C stops it):

```bash
blvm-wallet-gateway --config gateway.toml
```

### Status file

The service rewrites the `status_file` as JSON every 2 seconds and on every state change, for the console to read.
`state` is `starting`, `syncing`, `ready`, `node_unreachable` or `error`. The `node` block has `reachable`, `height`
and `syncing`. The `index` block has `indexed_height`, `target_height`, `state`, `pct`, `blocks_per_s`, `eta_s` and
`db_bytes`. The `electrum` block has `listening`, `listen`, `scope`, `max_clients` and `clients` (each client with
`id`, `client`, `from` and `since`).

## Check scripts

Both are in `scripts/`, use only the Python standard library, and hold no keys.

- `scripts/electrum-smoke.py HOST PORT [SCRIPTHASH]`: a quick check of a running server. It connects and calls
  `server.version`, `server.features`, `blockchain.headers.subscribe`, `blockchain.block.header` and
  `blockchain.estimatefee`. With a script hash it also reads history, balance, unspent outputs, the subscribe status
  and, for a transaction found, `transaction.get` and `get_merkle`. It prints one PASS or FAIL line per step and exits
  with a non-zero status if a step failed. It sends read requests only.
- `scripts/wallet-check.py HOST PORT [--config FILE] [--data DIR]`: a full check against the node's own blocks. It
  reads the node's RPC address and `rpc_user` / `rpc_password` from the gateway config file, then recomputes headers,
  transactions, merkle branches, histories and unspent outputs from the raw blocks and compares them with what the
  server answers. It also checks that a deliberately broken broadcast is refused. Ids are printed as their first 8 hex
  characters. Without `--config`, the file is `blvm/modules-data/blvm-wallet-gateway.toml` inside `DIR`; `DIR` is
  `--data`, else `$COMMONS_DATA`, else `~/commons-data`. A config that has only `rpc_cookie_file` is not supported by
  this script yet.

## Build from source

Linux only so far. You need the Rust toolchain named in `rust-toolchain.toml` (1.88.0; `rustup` picks it up by itself),
a C++ compiler (g++ or clang++) and libclang (for example `libclang-dev` on Debian or Ubuntu), because RocksDB is
compiled from source and its bindings are generated with bindgen.

`Cargo.toml` has a `[patch.crates-io]` block that points at four sibling folders: `../blvm-protocol`,
`../blvm-consensus`, `../blvm-primitives` and `../blvm-secp256k1`. These repositories must be cloned next to this one,
in the same parent folder:

```bash
mkdir bitcoin-commons && cd bitcoin-commons
git clone https://github.com/BTCDecoded/WalletConnect_module.git
git clone https://github.com/BTCDecoded/blvm-protocol.git
git clone https://github.com/BTCDecoded/blvm-consensus.git
git clone https://github.com/BTCDecoded/blvm-primitives.git
git clone https://github.com/BTCDecoded/blvm-secp256k1.git
```

Their `main` branches move often. This crate was built and tested against the commits below; check them out before
building:

```bash
git -C blvm-protocol   checkout 1bbc6fb   # 0.1.47
git -C blvm-consensus  checkout ba0dd3f   # 0.1.81
git -C blvm-primitives checkout ede6efb   # 0.1.34
git -C blvm-secp256k1  checkout 441173f   # 0.1.17
```

Then build and test inside this crate's folder:

```bash
cd WalletConnect_module
cargo build --release
cargo test
```

The binary is `target/release/blvm-wallet-gateway`.

`scripts/package.sh <out-dir> [binary]` lays out a folder (`index.json`, the versioned binary and `sha256sums.txt`)
from a binary you built yourself. It builds and publishes nothing.

## Not done yet

- TLS (SSL). The port is plain TCP only.
- Tor.
- Testing on mainnet. Only Testnet4 has been used.
- A posted build: no release, no binary, no checksums to download.
- A test with each real wallet app on a device. The Electrum protocol side is checked with the scripts above and with
  unit tests, not yet with every wallet app.

## License

MIT. See [LICENSE](LICENSE).
