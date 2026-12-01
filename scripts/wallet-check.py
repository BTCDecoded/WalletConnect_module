#!/usr/bin/env python3
"""Check a wallet service (Electrum protocol 1.4, plain TCP) against the node's own blocks.

usage: wallet-check.py HOST PORT [--data DIR] [--config FILE]

The Electrum answers are compared with ground truth that this script reads from the node over JSON-RPC
(blocks and headers) and parses itself: headers, transactions, merkle branches, histories and unspent
outputs are recomputed from the raw blocks. The node's RPC address and login are read from the service
config file the console writes, `<DIR>/blvm/modules-data/blvm-wallet-gateway.toml` (DIR defaults to
$COMMONS_DATA, else ~/commons-data); they are never printed. One RPC connection is kept open (the node
allows only about ten new connections per minute). Ids are shown as their first 8 hex characters.

Prints one PASS/FAIL line per step; exit status 0 only when every step passed. Standard library only,
Python 3.8 or newer. It only reads: the one write-like call is a deliberately broken broadcast, which the
service must refuse.
"""
import base64
import hashlib
import http.client
import json
import os
import re
import socket
import sys
import time
import urllib.parse

failures = 0
BIG_HISTORY = 200


def report(ok, step, detail=""):
    global failures
    if not ok:
        failures += 1
    print(("PASS" if ok else "FAIL") + "  " + step + ("  (" + detail + ")" if detail else ""))
    sys.stdout.flush()


def info(text):
    print("INFO  " + text)
    sys.stdout.flush()


def step(name, fn):
    try:
        detail = fn()
        report(True, name, detail or "")
        return True
    except Exception as e:  # noqa: BLE001 - every failure is reported, none aborts the run
        report(False, name, (type(e).__name__ + ": " + str(e))[:160])
        return False


def skip(name, why):
    report(False, name, "skipped: " + why)


# ---- small helpers --------------------------------------------------------------------------------


def sha256(b):
    return hashlib.sha256(b).digest()


def sha256d(b):
    return sha256(sha256(b))


def scripthash(script):
    """Electrum script hash: SHA-256 of the output script, byte-reversed, hex."""
    return sha256(script)[::-1].hex()


def short(txid):
    return txid[:8]


def varint(buf, pos):
    n = buf[pos]
    if n < 0xFD:
        return n, pos + 1
    if n == 0xFD:
        return int.from_bytes(buf[pos + 1:pos + 3], "little"), pos + 3
    if n == 0xFE:
        return int.from_bytes(buf[pos + 1:pos + 5], "little"), pos + 5
    return int.from_bytes(buf[pos + 1:pos + 9], "little"), pos + 9


def merkle_fold(leaf_display_hex, branch_display_hex, pos):
    """Fold a leaf up a branch; every id is display (reversed) hex. Returns the root in internal byte order."""
    node = bytes.fromhex(leaf_display_hex)[::-1]
    for sibling in branch_display_hex:
        sib = bytes.fromhex(sibling)[::-1]
        node = sha256d(node + sib) if pos % 2 == 0 else sha256d(sib + node)
        pos >>= 1
    return node


# ---- parsing a transaction and a block (independent of the service) -------------------------------


def parse_tx(buf, pos):
    """Returns (tx, new_pos). tx: raw bytes, txid (display hex), ins [(prev display hex, vout)], outs [(value, script)],
    coinbase flag. Handles the segwit encoding (the txid is the hash of the serialization without witness)."""
    start = pos
    pos += 4  # version
    segwit = buf[pos] == 0x00 and buf[pos + 1] != 0x00
    if segwit:
        pos += 2
    body_start = pos
    nin, pos = varint(buf, pos)
    ins = []
    coinbase = False
    for _ in range(nin):
        prev = buf[pos:pos + 32]
        vout = int.from_bytes(buf[pos + 32:pos + 36], "little")
        pos += 36
        slen, pos = varint(buf, pos)
        pos += slen + 4  # script + sequence
        if prev == b"\x00" * 32 and vout == 0xFFFFFFFF:
            coinbase = True
        ins.append((prev[::-1].hex(), vout))
    nout, pos = varint(buf, pos)
    outs = []
    for _ in range(nout):
        value = int.from_bytes(buf[pos:pos + 8], "little")
        pos += 8
        slen, pos = varint(buf, pos)
        outs.append((value, bytes(buf[pos:pos + slen])))
        pos += slen
    body_end = pos
    if segwit:
        for _ in range(nin):
            items, pos = varint(buf, pos)
            for _ in range(items):
                ilen, pos = varint(buf, pos)
                pos += ilen
    pos += 4  # locktime
    raw = bytes(buf[start:pos])
    stripped = bytes(buf[start:start + 4]) + bytes(buf[body_start:body_end]) + bytes(buf[pos - 4:pos])
    txid = sha256d(stripped)[::-1].hex()
    return {"raw": raw, "txid": txid, "ins": ins, "outs": outs, "coinbase": coinbase, "segwit": segwit}, pos


def parse_block(raw):
    header = raw[:80]
    pos = 80
    n, pos = varint(raw, pos)
    txs = []
    for _ in range(n):
        tx, pos = parse_tx(raw, pos)
        txs.append(tx)
    return {"header": header, "txs": txs, "index": {t["txid"]: i for i, t in enumerate(txs)}}


# ---- the node, over one kept-open JSON-RPC connection ---------------------------------------------


def read_config(path):
    text = open(path, encoding="utf-8").read()
    try:
        import tomllib  # Python 3.11+

        node = tomllib.loads(text).get("node", {})
        return node.get("rpc_url"), node.get("rpc_user"), node.get("rpc_password")
    except ImportError:
        pass
    section = None
    got = {}
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"^\[(.+)\]$", line)
        if m:
            section = m.group(1)
            continue
        m = re.match(r'^(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"', line)
        if m and section == "node":
            got[m.group(1)] = json.loads('"' + m.group(2) + '"')
    return got.get("rpc_url"), got.get("rpc_user"), got.get("rpc_password")


class Node:
    def __init__(self, url, user, password):
        u = urllib.parse.urlparse(url)
        self.host, self.port = u.hostname, u.port or 80
        self.auth = None
        if user is not None:
            self.auth = "Basic " + base64.b64encode((user + ":" + (password or "")).encode()).decode()
        self.conn = None
        self.next_id = 1
        self.blocks = {}

    def _open(self):
        self.conn = http.client.HTTPConnection(self.host, self.port, timeout=120)

    def call(self, method, *params):
        body = json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": list(params)})
        self.next_id += 1
        headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
        if self.auth:
            headers["Authorization"] = self.auth
        for attempt in (1, 2):
            try:
                if self.conn is None:
                    self._open()
                self.conn.request("POST", "/", body, headers)
                resp = self.conn.getresponse()
                data = resp.read()
                break
            except (http.client.HTTPException, OSError):
                self.conn = None
                if attempt == 2:
                    raise
        if resp.status == 401:
            raise RuntimeError("the node refused the login (HTTP 401)")
        try:
            msg = json.loads(data)
        except ValueError:
            raise RuntimeError("the node answered HTTP %d without JSON" % resp.status)
        if msg.get("error"):
            raise RuntimeError("node error %s" % str(msg["error"])[:100])
        return msg.get("result")

    def tip(self):
        return int(self.call("getblockcount"))

    def hash_at(self, height):
        return self.call("getblockhash", height)

    def header_hex(self, height):
        return self.call("getblockheader", self.hash_at(height), False)

    def block(self, height):
        b = self.blocks.get(height)
        if b is None:
            raw = bytes.fromhex(self.call("getblock", self.hash_at(height), 0))
            b = parse_block(raw)
            if len(self.blocks) > 64:
                self.blocks.clear()
            self.blocks[height] = b
        return b


# ---- the Electrum client --------------------------------------------------------------------------


class Electrum:
    def __init__(self, host, port):
        self.host, self.port = host, port
        self.connect()

    def connect(self):
        self.sock = socket.create_connection((self.host, self.port), timeout=60)
        self.buf = b""
        self.next_id = 1

    def call(self, method, *params, timeout=60):
        ident = self.next_id
        self.next_id += 1
        self.sock.settimeout(timeout)
        self.sock.sendall((json.dumps({"jsonrpc": "2.0", "id": ident, "method": method, "params": list(params)}) + "\n").encode())
        while True:
            while b"\n" not in self.buf:
                chunk = self.sock.recv(1 << 16)
                if not chunk:
                    raise ConnectionError("connection closed")
                self.buf += chunk
            raw, self.buf = self.buf.split(b"\n", 1)
            msg = json.loads(raw)
            if isinstance(msg, dict) and msg.get("id") == ident:
                if msg.get("error") is not None:
                    err = msg["error"]
                    code = err.get("code") if isinstance(err, dict) else None
                    text = err.get("message") if isinstance(err, dict) else err
                    raise ElectrumError(code, str(text))
                return msg["result"]
            # a notification (subscription): skip

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class ElectrumError(RuntimeError):
    def __init__(self, code, message):
        super().__init__("error %s: %s" % (code, message[:100]))
        self.code = code


# ---- the checks -----------------------------------------------------------------------------------


def find_block(node, tip):
    """A block from the middle of the chain with several transactions: a non-coinbase transaction whose first output
    has a plain script, and a second non-coinbase transaction (which has inputs). Returns (height, block) or None."""
    budget = 1500
    for start in (tip // 2, tip // 4, (3 * tip) // 4, max(tip - 1500, 1)):
        for h in range(max(start, 1), min(start + 600, tip)):
            if budget <= 0:
                return None
            budget -= 1
            b = node.block(h)
            non_cb = [t for t in b["txs"] if not t["coinbase"]]
            if len(b["txs"]) >= 4 and len(non_cb) >= 2 and any(t["outs"] and t["outs"][0][1][:1] != b"\x6a" and t["outs"][0][1] for t in non_cb):
                return h, b
    return None


def main():
    argv = sys.argv[1:]
    data = os.environ.get("COMMONS_DATA") or os.path.join(os.path.expanduser("~"), "commons-data")
    config = None
    pos_args = []
    i = 0
    while i < len(argv):
        if argv[i] == "--data" and i + 1 < len(argv):
            data = argv[i + 1]
            i += 2
        elif argv[i] == "--config" and i + 1 < len(argv):
            config = argv[i + 1]
            i += 2
        else:
            pos_args.append(argv[i])
            i += 1
    if len(pos_args) != 2:
        print(__doc__)
        return 2
    host, port = pos_args[0], int(pos_args[1])
    config = config or os.path.join(data, "blvm", "modules-data", "blvm-wallet-gateway.toml")
    try:
        url, user, password = read_config(config)
        if not url:
            raise ValueError("no [node] rpc_url in the config")
        node = Node(url, user, password)
        node_tip = node.tip()
    except Exception as e:  # noqa: BLE001
        report(False, "node over JSON-RPC", (type(e).__name__ + ": " + str(e))[:160])
        return 1
    report(True, "node over JSON-RPC", "tip %d, config %s" % (node_tip, os.path.basename(config)))
    try:
        ele = Electrum(host, port)
    except OSError as e:
        report(False, "connect to the wallet service", str(e))
        return 1
    report(True, "connect to the wallet service")
    st = {}

    def version():
        r = ele.call("server.version", "wallet-check", ["1.4", "1.4"])
        assert isinstance(r, list) and r[1] == "1.4", r
        return r[0]

    ok = step("server.version", version)
    if not ok:
        return 1

    def tip():
        for attempt in range(4):
            r = ele.call("blockchain.headers.subscribe")
            n = node.tip()
            if r["height"] == n:
                st["tip"] = n
                assert len(r["hex"]) == 160
                assert r["hex"] == node.header_hex(n), "tip header differs from the node's"
                return "height %d" % n
            time.sleep(3)
        raise AssertionError("service tip %d, node tip %d" % (r["height"], n))

    if not step("tip height equals the node's", tip):
        return 1
    T = st["tip"]

    def genesis():
        feat = ele.call("server.features")
        g = node.hash_at(0)
        assert feat["genesis_hash"] == g, "server.features genesis differs from the node's"
        h0 = ele.call("blockchain.block.header", 0)
        assert sha256d(bytes.fromhex(h0))[::-1].hex() == g, "header 0 does not hash to the genesis hash"
        return "genesis " + short(g)

    step("genesis hash", genesis)

    def headers():
        for h in sorted({0, 1, T // 2, T}):
            got = ele.call("blockchain.block.header", h)
            want = node.header_hex(h)
            assert got == want, "header at height %d differs from the node's" % h
        return "heights 0, 1, %d, %d match getblockheader" % (T // 2, T)

    step("headers at 0, 1, middle, tip", headers)

    def header_range():
        start = max(T // 2 - 10, 0)
        r = ele.call("blockchain.block.headers", start, 20)
        assert r["count"] == 20 and len(r["hex"]) == 20 * 160, "count %s" % r.get("count")
        for k in range(20):
            assert r["hex"][k * 160:(k + 1) * 160] == node.header_hex(start + k), "header %d differs" % (start + k)
        return "20 headers from %d" % start

    step("headers range", header_range)

    found = find_block(node, T)
    if not found:
        info("no mid-chain block with several transactions found within 1500 blocks")
        skip("transaction checks", "no suitable block")
        found = None
    else:
        H, blk = found
        info("test block at height %d with %d transactions" % (H, len(blk["txs"])))
    header_root = None
    if found:
        header_root = blk["header"][36:68]
        non_cb = [t for t in blk["txs"] if not t["coinbase"]]
        # the transaction under test: its first output's script (plain) with a history that is not huge
        cands = [t for t in non_cb if t["outs"] and t["outs"][0][1] and t["outs"][0][1][:1] != b"\x6a"]
        chosen = None
        for t in cands[:12]:
            sh = scripthash(t["outs"][0][1])
            try:
                n = len(ele.call("blockchain.scripthash.get_history", sh))
            except Exception:  # noqa: BLE001
                continue
            if n <= BIG_HISTORY:
                chosen = t
                break
        if chosen is None:
            chosen = cands[0]
        tx = chosen
        script = tx["outs"][0][1]
        sh = scripthash(script)
        tag = short(tx["txid"])
        st["tx"], st["sh"], st["script"], st["H"] = tx, sh, script, H

        def history():
            hist = ele.call("blockchain.scripthash.get_history", sh)
            st["history"] = hist
            entries = [e for e in hist if e["tx_hash"] == tx["txid"]]
            assert entries, "the transaction is not in the history"
            assert entries[0]["height"] == H, "listed at height %s, expected %d" % (entries[0]["height"], H)
            confirmed = [e["height"] for e in hist if e["height"] > 0]
            assert confirmed == sorted(confirmed), "confirmed history is not ordered by height"
            first_mem = next((k for k, e in enumerate(hist) if e["height"] <= 0), len(hist))
            assert all(e["height"] <= 0 for e in hist[first_mem:]), "mempool entries are not last"
            return "%s: tx %s at %d, %d entries, ordered" % (short(sh), tag, H, len(hist))

        step("get_history contains the transaction, ordered", history)

        def tx_get():
            raw = ele.call("blockchain.transaction.get", tx["txid"])
            assert bytes.fromhex(raw) == tx["raw"], "bytes differ from the block's (service %d, block %d)" % (len(raw) // 2, len(tx["raw"]))
            return "%s: %d bytes%s" % (tag, len(tx["raw"]), ", segwit encoding" if tx["segwit"] else "")

        step("transaction.get equals the block's bytes", tx_get)

        def merkle():
            r = ele.call("blockchain.transaction.get_merkle", tx["txid"], H)
            pos = blk["index"][tx["txid"]]
            assert r["pos"] == pos, "pos %s, block position %d" % (r["pos"], pos)
            got = merkle_fold(tx["txid"], r["merkle"], r["pos"])
            assert got == header_root, "the branch does not lead to the header's merkle root"
            st["pos"] = pos
            return "%s: pos %d, branch %d, root matches the node's header" % (tag, pos, len(r["merkle"]))

        step("get_merkle leads to the header's root", merkle)

        def from_pos():
            pos = blk["index"][tx["txid"]]
            got = ele.call("blockchain.transaction.id_from_pos", H, pos)
            assert got == tx["txid"], "id_from_pos returned another id"
            return "pos %d -> %s" % (pos, tag)

        step("id_from_pos", from_pos)

        def listunspent():
            u = ele.call("blockchain.scripthash.listunspent", sh)
            st["unspent"] = u
            b = ele.call("blockchain.scripthash.get_balance", sh)
            conf = sum(x["value"] for x in u if x["height"] > 0)
            assert b["confirmed"] == conf, "balance %d, listunspent sum %d" % (b["confirmed"], conf)
            if not any(e["height"] <= 0 for e in st.get("history", [])):
                assert b["unconfirmed"] == sum(x["value"] for x in u if x["height"] <= 0), "unconfirmed differs"
            return "%d outputs, %d sat" % (len(u), conf)

        step("get_balance equals the sum of listunspent", listunspent)

        hist = st.get("history")
        if hist is not None:
            def in_blocks():
                confirmed = [e for e in hist if e["height"] > 0][:BIG_HISTORY]
                for e in confirmed:
                    b = node.block(e["height"])
                    assert e["tx_hash"] in b["index"], "%s is not in the block at height %d" % (short(e["tx_hash"]), e["height"])
                return "%d transactions found in their blocks" % len(confirmed)

            step("every listed transaction is in its block", in_blocks)

            def recompute():
                confirmed = [e for e in hist if e["height"] > 0]
                if len(hist) > BIG_HISTORY:
                    return "skipped: %d history entries (limit %d)" % (len(hist), BIG_HISTORY)
                coins = {}
                spent = set()
                for e in confirmed:
                    b = node.block(e["height"])
                    t = b["txs"][b["index"][e["tx_hash"]]]
                    for vout, (value, sc) in enumerate(t["outs"]):
                        if sc == st["script"]:
                            coins[(t["txid"], vout)] = (value, e["height"])
                    for prev in t["ins"]:
                        spent.add(prev)
                want = {(k[0], k[1], v[0], v[1]) for k, v in coins.items() if k not in spent}
                got = {(u["tx_hash"], u["tx_pos"], u["value"], u["height"]) for u in st["unspent"] if u["height"] > 0}
                assert want == got, "recomputed %d unspent, service lists %d (%d only in ours, %d only in the service's)" % (
                    len(want), len(got), len(want - got), len(got - want))
                return "%d unspent outputs recomputed from %d blocks match" % (len(want), len(confirmed))

            step("unspent set recomputed from blocks equals listunspent", recompute)

        def spending():
            others = [t for t in non_cb if t["txid"] != tx["txid"]]
            checked = 0
            for t in others:
                for (prev_id, vout) in t["ins"]:
                    try:
                        raw = ele.call("blockchain.transaction.get", prev_id)
                    except ElectrumError:
                        continue
                    ptx, _ = parse_tx(bytes.fromhex(raw), 0)
                    assert ptx["txid"] == prev_id, "the previous transaction's bytes do not hash to its id"
                    value, psc = ptx["outs"][vout]
                    psh = scripthash(psc)
                    h2 = ele.call("blockchain.scripthash.get_history", psh)
                    if len(h2) > BIG_HISTORY:
                        continue
                    ids = {e["tx_hash"]: e["height"] for e in h2}
                    assert prev_id in ids, "the funding transaction %s is missing from its script's history" % short(prev_id)
                    assert t["txid"] in ids and ids[t["txid"]] == H, "the spending transaction %s is missing or at the wrong height" % short(t["txid"])
                    assert ids[prev_id] <= H, "the funding transaction is listed after the spending one"
                    u2 = ele.call("blockchain.scripthash.listunspent", psh)
                    assert not any(u["tx_hash"] == prev_id and u["tx_pos"] == vout for u in u2), "the spent coin is still listed as unspent"
                    checked += 1
                    return "%s spends %s:%d, script %s: both in the history, coin not unspent" % (short(t["txid"]), short(prev_id), vout, short(psh))
            raise AssertionError("no spending input could be checked in this block (%d candidates)" % len(others))

        step("a spent coin: funding and spending in the history, not unspent", spending)

        def subscribe():
            s = ele.call("blockchain.scripthash.subscribe", sh)
            h = ele.call("blockchain.scripthash.get_history", sh)
            if not h:
                assert s is None, "status must be null for an empty history"
                return "empty history, status null"
            text = "".join("%s:%d:" % (e["tx_hash"], e["height"]) for e in h)
            assert s == hashlib.sha256(text.encode()).hexdigest(), "status differs from SHA-256 of the history list"
            return "status %s over %d entries" % (s[:8], len(h))

        step("subscribe status equals SHA-256 of the history list", subscribe)

        def coinbase_script():
            cb = blk["txs"][0]
            pay = next((sc for (v, sc) in cb["outs"] if v > 0 and sc and sc[:1] != b"\x6a"), None)
            assert pay is not None, "the coinbase has no plain payout"
            t0 = time.time()
            try:
                r = ele.call("blockchain.scripthash.get_history", scripthash(pay), timeout=30)
                return "answered with %d entries in %.1f s" % (len(r), time.time() - t0)
            except ElectrumError as e:
                if time.time() - t0 > 30:
                    raise
                return "refused cleanly in %.1f s (%s)" % (time.time() - t0, e)
            except (socket.timeout, ConnectionError, OSError):
                ele.close()
                ele.connect()
                ele.call("server.version", "wallet-check", ["1.4", "1.4"])
                raise AssertionError("no answer within 30 s (connection restarted)")

        step("a coinbase payout script answers or is refused within 30 s", coinbase_script)

    def unused():
        sc = bytes([0x76, 0xA9, 0x14]) + os.urandom(20) + bytes([0x88, 0xAC])
        sh0 = scripthash(sc)
        assert ele.call("blockchain.scripthash.get_history", sh0) == []
        b = ele.call("blockchain.scripthash.get_balance", sh0)
        assert b["confirmed"] == 0 and b["unconfirmed"] == 0, b
        assert ele.call("blockchain.scripthash.listunspent", sh0) == []
        assert ele.call("blockchain.scripthash.subscribe", sh0) is None, "status of an unused script must be null"
        return "history empty, balance 0, status null"

    step("an unused script hash is empty", unused)

    def fee():
        r = ele.call("blockchain.estimatefee", 2)
        assert r == -1 or r > 0, r
        return str(r)

    step("estimatefee", fee)

    def ping():
        assert ele.call("server.ping") is None
        return "null"

    step("ping", ping)

    def garbage():
        try:
            r = ele.call("blockchain.transaction.broadcast", "deadbeef")
        except ElectrumError as e:
            return "refused: %s" % e
        raise AssertionError("a garbage transaction was accepted: %s" % str(r)[:40])

    step("a garbage broadcast is refused", garbage)

    ele.close()
    print("FAIL: %d step(s) failed" % failures if failures else "PASS  all steps")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
