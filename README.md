# blvm-wallet-gateway

A small service that lets existing wallets (Sparrow, Electrum, BlueWallet) use your own node.
It reads the node only through its normal JSON-RPC over HTTP, keeps an address index
(`blvm-wallet-index`, in a sled database) and serves the Electrum protocol to wallets.
The console starts and supervises it. It runs on a Raspberry Pi.

**No keys.** It never creates wallets and never touches private keys, seeds or signing.
Logs and the status file hold no addresses, script hashes, transaction ids or credentials.

## Run

    blvm-wallet-gateway --config gateway.toml      # foreground, logs to stderr, SIGTERM stops it

## Config (read at start; restart to change)

    network = "testnet4"
    data_dir = "/var/lib/gateway"              # index database in data_dir/index
    status_file = "/var/lib/gateway/status.json"
    [node]
    rpc_url = "http://127.0.0.1:48332"         # plain HTTP only
    rpc_cookie_file = "<node data>/.cookie"    # or rpc_user + rpc_password
    # rpc_rate = 5                             # optional: RPC token units per second, 0.1 to 5000
    [electrum]
    listen = "0.0.0.0:50001"
    scope = "lan"                              # device | lan | anywhere
    max_clients = 32
    # serve_during_node_sync = false           # true: serve wallets while the node is still in initial block download (testing)
    [index]
    # cache_mb = 128                           # database page cache in MiB, 8 to 4096

## Status file

JSON, rewritten atomically every 2 s and on state change: `state` (`starting`, `syncing`, `ready`,
`node_unreachable`, `error`), `node` (`reachable`, `height`, `syncing`), `index` (height, `pct`,
`blocks_per_s`, `eta_s`, `db_bytes`) and `electrum`. Wallets are accepted only when the index has
reached the node tip and the node itself is not in initial block download (`node.syncing`; the
index state is `waiting_for_node` while it is). A fatal index error (it no longer matches the node,
or a reorganization deeper than 1000 blocks) sets `state` to `error`, closes the Electrum port and
drops the clients: stop, delete `data_dir/index`, start. An unreachable node only pauses sync.

## Limits

Per script hash the server answers at most 20 000 history entries (confirmed plus unconfirmed);
above that `get_history`, `get_mempool`, `listunspent`, `get_balance` and `subscribe` answer
"history too large". A batch holds at most 100 requests. `sendrawtransaction` is sent once and never
repeated automatically. A single `server.version` string of the form `1.4` or `1.4.x` is accepted.
`rpc_url` must not contain `user:password@`.

## Build (Linux only, inside the OrbStack machine)

    orb -m blvm-build bash -lc '. "$HOME/.cargo/env"; cd <repo>/blvm-wallet-gateway && export CARGO_TARGET_DIR="$HOME/blvm-target/blvm-wallet-gateway" && cargo build --release'
    scripts/package.sh <out-dir> <path to the release binary>

Rebuild the index: stop, delete `data_dir/index`, start.
