#!/usr/bin/env python3
"""Smoke test for an Electrum server (protocol 1.4, plain TCP).

usage: electrum-smoke.py host port [scripthash]

Prints one PASS/FAIL line per step and exits non-zero if any step failed. Script hashes and
transaction ids are shown only as their first 8 hex characters. Standard library only; it holds
no keys and sends nothing but read requests.
"""
import hashlib
import json
import socket
import sys

failures = 0


def report(ok, step, detail=""):
    global failures
    if not ok:
        failures += 1
    print(("PASS" if ok else "FAIL") + "  " + step + ("  (" + detail + ")" if detail else ""))
    sys.stdout.flush()


class Client:
    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port), timeout=60)
        self.buf = b""
        self.next_id = 1

    def call(self, method, *params):
        ident = self.next_id
        self.next_id += 1
        line = json.dumps({"jsonrpc": "2.0", "id": ident, "method": method, "params": list(params)})
        self.sock.sendall(line.encode() + b"\n")
        while True:
            while b"\n" not in self.buf:
                chunk = self.sock.recv(1 << 16)
                if not chunk:
                    raise ConnectionError("connection closed")
                self.buf += chunk
            raw, self.buf = self.buf.split(b"\n", 1)
            message = json.loads(raw)
            if isinstance(message, dict) and message.get("id") == ident:
                if "error" in message:
                    raise RuntimeError("error %s: %s" % (message["error"].get("code"), message["error"].get("message")))
                return message["result"]
            # anything else is a notification: skip


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def merkle_root(leaf_display_hex, branch_display_hex, pos):
    """Fold a leaf up a branch; every hash is in display (reversed) hex."""
    node = bytes.fromhex(leaf_display_hex)[::-1]
    for sibling in branch_display_hex:
        sib = bytes.fromhex(sibling)[::-1]
        node = sha256d(node + sib) if pos % 2 == 0 else sha256d(sib + node)
        pos >>= 1
    return node


def step(name, fn):
    try:
        detail = fn()
        report(True, name, detail or "")
        return True
    except Exception as e:  # noqa: BLE001 - every failure is reported
        report(False, name, str(e)[:120])
        return False


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    host, port = sys.argv[1], int(sys.argv[2])
    scripthash = sys.argv[3] if len(sys.argv) > 3 else None
    state = {}
    try:
        c = Client(host, port)
    except OSError as e:
        report(False, "connect", str(e))
        return 1
    report(True, "connect")

    def version():
        r = c.call("server.version", "electrum-smoke", ["1.4", "1.4"])
        assert r[1] == "1.4", r
        return r[0]

    def features():
        r = c.call("server.features")
        assert r["protocol_max"] == "1.4" and len(r["genesis_hash"]) == 64, r
        assert r["hash_function"] == "sha256"
        return "genesis " + r["genesis_hash"][:8]

    def tip():
        r = c.call("blockchain.headers.subscribe")
        assert len(r["hex"]) == 160 and r["height"] > 0, r
        state["tip"] = r
        return "height %d" % r["height"]

    def headers():
        height = state["tip"]["height"]
        for h in sorted({0, 1, height // 2, height}):
            header = c.call("blockchain.block.header", h)
            assert len(header) == 160, h
        # a checkpoint proof: branch of header 1 leads to the root served with it
        cp = height
        r = c.call("blockchain.block.header", 1, cp)
        leaf = hashlib.sha256(hashlib.sha256(bytes.fromhex(r["header"])).digest()).digest()[::-1].hex()
        root = merkle_root(leaf, r["branch"], 1)[::-1].hex()
        assert root == r["root"], "checkpoint branch does not lead to the root"
        many = c.call("blockchain.block.headers", 0, 3)
        assert many["count"] == 3 and len(many["hex"]) == 3 * 160, many["count"]
        return "heights 0..%d, checkpoint %d" % (height, cp)

    def fee():
        r = c.call("blockchain.estimatefee", 2)
        assert r == -1 or r > 0, r
        return str(r)

    ok = step("server.version", version)
    step("server.features", features)
    if step("blockchain.headers.subscribe", tip):
        step("blockchain.block.header", headers)
    step("blockchain.estimatefee", fee)

    if scripthash and ok:
        tag = scripthash[:8]

        def history():
            h = c.call("blockchain.scripthash.get_history", scripthash)
            assert isinstance(h, list)
            state["history"] = h
            return "%s: %d entries" % (tag, len(h))

        def balance():
            b = c.call("blockchain.scripthash.get_balance", scripthash)
            assert "confirmed" in b and "unconfirmed" in b, b
            return "%s: confirmed %d, unconfirmed %d" % (tag, b["confirmed"], b["unconfirmed"])

        def unspent():
            u = c.call("blockchain.scripthash.listunspent", scripthash)
            assert isinstance(u, list)
            state["unspent"] = u
            return "%s: %d outputs, %d sat" % (tag, len(u), sum(x["value"] for x in u))

        def status():
            s = c.call("blockchain.scripthash.subscribe", scripthash)
            history = state.get("history")
            if history is None:
                return "skipped"
            if not history:
                assert s is None, "status must be null for an empty history"
            else:
                text = "".join("%s:%d:" % (e["tx_hash"], e["height"]) for e in history)
                assert s == hashlib.sha256(text.encode()).hexdigest(), "status does not match the history"
            return "%s: status %s" % (tag, "null" if s is None else s[:8])

        step("scripthash.get_history", history)
        step("scripthash.get_balance", balance)
        step("scripthash.listunspent", unspent)
        step("scripthash.subscribe status", status)

        confirmed = [e for e in state.get("history", []) if e["height"] > 0]
        if confirmed:
            entry = confirmed[0]
            txtag = entry["tx_hash"][:8]

            def tx_get():
                raw = c.call("blockchain.transaction.get", entry["tx_hash"])
                data = bytes.fromhex(raw)
                # legacy txid: hash of the stripped serialization; segwit is checked via get_merkle
                state["raw_len"] = len(data)
                assert len(data) > 60, "transaction is too short"
                return "%s: %d bytes" % (txtag, len(data))

            def tx_merkle():
                r = c.call("blockchain.transaction.get_merkle", entry["tx_hash"], entry["height"])
                header = bytes.fromhex(c.call("blockchain.block.header", entry["height"]))
                header_root = header[36:68]
                got = merkle_root(entry["tx_hash"], r["merkle"], r["pos"])
                assert got == header_root, "merkle branch does not lead to the header merkle root"
                again = c.call("blockchain.transaction.id_from_pos", entry["height"], r["pos"])
                assert again == entry["tx_hash"], "id_from_pos disagrees"
                return "%s: pos %d, branch %d, root matches header" % (txtag, r["pos"], len(r["merkle"]))

            step("transaction.get", tx_get)
            step("transaction.get_merkle", tx_merkle)
        else:
            print("SKIP  transaction.get / get_merkle  (no confirmed history for this script hash)")

    c.sock.close()
    print("%s: %d step(s) failed" % ("FAIL" if failures else "PASS", failures) if failures else "PASS  all steps")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
