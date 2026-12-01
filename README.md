# blvm-wallet-gateway

A small service that lets existing wallets (Sparrow, Electrum, BlueWallet) use your own node.
It reads the node only through its normal JSON-RPC over HTTP, keeps a compact address index
(tiny rows in a RocksDB database) and serves the Electrum protocol to wallets.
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
    # serve_during_node_sync = false           # true: serve wallets while the node is still syncing (testing)
    [index]
    # cache_mb = 128                           # database block cache in MiB, 8 to 4096
    # block_cache_mb = 64                      # raw blocks kept in memory for wallet questions, 4 to 4096

## The index

Compact, in the style of electrs. The database holds only tiny rows (all numbers big-endian):
`H`+height -> 80-byte header; `F`+script hash[..8]+height ("a script was paid at this height");
`S`+spent txid[..8]+vout+height ("this outpoint was spent at this height"); `T`+txid[..8]+height
("a transaction is in the block at this height"); and a schema marker (`compact-2`) and the tip.
No values, scripts or full hashes are stored, and outputs that start with OP_RETURN get no row.
When a wallet asks about a script the gateway takes the candidate heights from the rows, reads
those blocks from the node (`getblock <hash> 0`, kept in a bytes-capped cache) and checks the full
script hash and the exact spent outpoint there. Rows of blocks a reorganisation dropped may stay:
they are only false candidates. Unconfirmed transactions live in memory only (nothing about them is
stored, so a restart cannot show a transaction that is gone). Resolved states are cached only for
script hashes some wallet has subscribed to; a block, a mempool transaction or a rollback that
touches a watched script (an output paying it, an input spending one of its outpoints) is reported
to the subscribers.

Engine: RocksDB (an LSM tree, as electrs uses), because hundreds of millions of tiny keys inserted
in random order is its workload; the earlier sled engine did not hold its memory limit with it.
One block cache of `cache_mb` (default 128 MiB, it also holds the index and filter blocks), at most
two 32 MiB write buffers, 256 open files, no memory-mapped reads, 2 background jobs; lz4 for the
upper levels and zstd for the bottom one. Expect the process to stay under about 300 MB resident
with the defaults, also during a full backfill. The write-ahead log is on (a block's rows are
written in one atomic batch) and is synced with the status/flush loop, not on every write.

A data folder in another format (the earlier sled engine's, or an unknown marker) is refused at start:
`state` is `error` in the status file with "index format changed, rebuild the index", and the
process exits. Nothing is deleted: stop, delete `data_dir/index`, start.

## Status file

JSON, rewritten atomically every 2 s and on state change: `state` (`starting`, `syncing`, `ready`,
`node_unreachable`, `error`), `node` (`reachable`, `height`, `syncing`), `index` (height, `pct`,
`blocks_per_s`, `eta_s`, `db_bytes`) and `electrum`; `index_engine` is `compact-index 2`. Readiness: the service opens (accepts wallets) only when the index has
reached the node's best block and the node is not syncing (`node.syncing`; the index state is
`waiting_for_node` while it is). Opening needs a headers lead of 6 or less (`getblockchaininfo`
`headers` minus `blocks`) and a tip younger than 6 hours (the time of the node's best block against the
system clock). While the index is still backfilling and no such check has run yet, `node.syncing` is
already true when the best block is older than 6 hours (read from the one `getblockheader` the round makes
anyway). The `initialblockdownload` flag is ignored when both `blocks` and `headers` are given, because the
official node was seen reporting `true` fully synced and `false` far behind; if either is missing, that
flag decides, and without it the node is not syncing. An open service closes only when the headers lead is
above 12 on two re-checks in a row (re-checked every 30 s), or when the node's best block is more than 3
blocks below our tip or has been below it for 3 rounds in a row. Tip age alone never closes it: a long gap
between blocks must not close a ready service. A lead between 7 and 12 neither opens a closed service nor
closes an open one.
`serve_during_node_sync = true` skips the gate (for a test against an old or frozen chain); `node.syncing` is still reported. A fatal index error (it no longer matches the node,
or a reorganization deeper than 1000 blocks) sets `state` to `error`, closes the Electrum port and
drops the clients: stop, delete `data_dir/index`, start. An unreachable node only pauses sync.
When the node cannot serve a block it should have, the index waits (5 s growing to 60 s); after 30
minutes in which the node does not report syncing, `error` becomes "the node does not have block
<height>. If the node is pruned, wallet connections cannot work." The 30-minute clock for a missing
block restarts whenever the node reports syncing again or the service restarts.

## Running on a small computer

Memory is set by two numbers in `[index]`: `cache_mb` (default 128) is the database block cache, and
`block_cache_mb` (default 64) is the cache of raw blocks kept in memory for wallet questions. The database
also uses two 32 MB write buffers and at most 256 open files (`max_open_files`). The node must keep all
blocks (no pruning): the index asks it for any block a wallet question needs, and a pruned node cannot
answer. Measured on Testnet4 on 2026-11-12: a full build of 124 378 blocks took about 27 minutes on a
desktop-class ARM machine, the index took 591 MB on disk, and the process held about 165 MB resident
memory at the end of the build.

## Limits

Per script hash the server answers at most 20 000 history entries (confirmed plus unconfirmed), and
only for a script paid at no more than 5000 heights; above that `get_history`, `get_mempool`,
`listunspent`, `get_balance` and `subscribe` answer "history too large" (the height limit is checked
before any block is fetched). A batch holds at most 100 requests. `sendrawtransaction` is sent once and never
repeated automatically. A single `server.version` string of the form `1.4` or `1.4.x` is accepted.
`rpc_url` must not contain `user:password@`.

## Build (Linux only, inside the OrbStack machine)

    orb -m blvm-build bash -lc '. "$HOME/.cargo/env"; cd <repo>/blvm-wallet-gateway && export CARGO_TARGET_DIR="$HOME/blvm-target/blvm-wallet-gateway" && cargo build --release'
    scripts/package.sh <out-dir> <path to the release binary>

Rebuild the index: stop, delete `data_dir/index`, start.
