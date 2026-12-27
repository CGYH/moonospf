"""Build deterministic OSPFv2 lab traffic from field values, without a pcap or MoonBit."""

import argparse
import json
import struct
from ipaddress import IPv4Address
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
ROOT, ABR, SPOKE, ISLAND, RETIRING, REMOTE = [f"192.0.2.{i}" for i in range(11, 17)]
DR = "10.70.0.12"
MASK = "255.255.255.0"
ZERO = "0.0.0.0"


def addr(ip):
    return IPv4Address(ip).packed


def packet(kind, sender, body, auth_type=0, auth=bytes(8)):
    # RFC 2328 A.3.1 and D.4. Include AuType but exclude authentication data.
    header = struct.pack("!BBH4sIHH", 2, kind, 24 + len(body), addr(sender), 0, 0, auth_type)
    if auth_type != 2:
        total = sum(word for word, in struct.iter_unpack("!H", header + body))
        checksum = (-total) % 65535
        header = header[:12] + struct.pack("!H", checksum) + header[14:]
    return header + auth + body


def hello(*peers):
    return (struct.pack("!4sHBBI4s4s", addr(MASK), 5, 2, 80, 20, addr(DR), addr("10.70.0.11"))
            + b"".join(map(addr, peers)))


def lsa(kind, link_id, adv, body, revision=1):
    raw = struct.pack("!HBB4s4sIHH", 6, 2, kind, addr(link_id), addr(adv),
                      0x80000000 + revision, 0, 20 + len(body)) + body
    # RFC 2328 §12.1.7. Choose the two bytes so both the sum and the
    # index-weighted sum vanish modulo 255. Exclude LS age (bytes 0 and 1).
    total = sum(raw[2:])
    weighted = sum(i * octet for i, octet in enumerate(raw[2:], 2))
    high = (weighted - 17 * total) % 255 or 255
    low = (-total - high) % 255 or 255
    return raw[:16] + bytes([high, low]) + raw[18:]


def flush(item):
    return struct.pack("!H", 3600) + item[2:]


def router(rid, flags, links, revision=1):
    body = struct.pack("!BxH", flags, len(links))
    for kind, target, data, cost in links:
        body += struct.pack("!4s4sBxH", addr(target), addr(data), kind, cost)
    return lsa(1, rid, rid, body, revision)


def external(prefix, adv, metric, *, mask=MASK, forwarding=ZERO, e2=False, revision=1):
    body = struct.pack("!4sI4sI", addr(mask), metric | (int(e2) << 31), addr(forwarding), 712)
    return lsa(5, prefix, adv, body, revision)


def headers(items):
    return b"".join(item[:20] for item in items)


def description(sender, flags, number, *items):
    return packet(2, sender, struct.pack("!HBBI", 1500, 2, flags, number) + headers(items))


def request(sender, *items):
    return packet(3, sender, b"".join(bytes(3) + item[3:12] for item in items))


def update(sender, *items):
    return packet(4, sender, struct.pack("!I", len(items)) + b"".join(items))


def ack(sender, *items):
    return packet(5, sender, headers(items))


def lab():
    # Offline observations, not a simulated neighbor state machine. A shared
    # LAN connects the root to the ABR. The other exit is a point-to-point link.
    p2p = (1, SPOKE, "10.71.0.1", 3)
    original = router(ROOT, 0, [(2, DR, "10.70.0.11", 16), p2p])
    cheaper = router(ROOT, 0, [(2, DR, "10.70.0.11", 7), p2p], revision=2)
    abr = router(ABR, 1, [(2, DR, DR, 11)])
    spoke = router(SPOKE, 0, [(1, ROOT, "10.71.0.2", 8), (3, "10.13.0.0", MASK, 6)])
    island = router(ISLAND, 2, [(3, "10.14.0.0", MASK, 1)])  # no reverse link
    retiring = router(RETIRING, 2, [(2, DR, "10.70.0.15", 4)])
    lan = lsa(2, DR, ABR, addr(MASK) + b"".join(map(addr, [ABR, ROOT, ISLAND, RETIRING])))
    broad = lsa(3, "172.20.0.0", ABR, addr("255.255.0.0") + struct.pack("!I", 3))
    narrow = lsa(3, "172.20.8.0", ABR, addr("255.255.248.0") + struct.pack("!I", 9))
    temporary = lsa(3, "10.99.0.0", ABR, addr(MASK) + struct.pack("!I", 2))
    asbr = lsa(4, REMOTE, ABR, struct.pack("!II", 0, 14))
    old = external("198.51.100.0", REMOTE, 20, mask="255.255.255.128")
    new = external("198.51.100.0", REMOTE, 5, mask="255.255.255.128", revision=2)
    forwarded = external("203.0.113.0", REMOTE, 12, forwarding="172.20.10.1", e2=True)
    withdrawn = external("10.98.0.0", REMOTE, 4)
    blocked = [external("10.81.0.0", ISLAND, 1), external("10.82.0.0", RETIRING, 2),
               external("10.83.0.0", REMOTE, 3, forwarding="10.84.0.1")]
    first = [abr, retiring, lan, spoke, island, broad, narrow]
    second = [temporary, old, forwarded, withdrawn, *blocked]
    gone = [flush(item) for item in [retiring, temporary, withdrawn]]
    return [
        packet(1, ROOT, hello(ABR, RETIRING)),
        packet(1, ABR, hello(ROOT)),
        packet(1, RETIRING, hello()),
        description(ABR, 7, 700),
        description(ROOT, 2, 700, original),
        description(ABR, 3, 701, *first),
        request(ROOT, *first),
        description(ABR, 1, 702, asbr, *second),
        request(ABR, original),
        request(ROOT, asbr, *second),
        update(ROOT, original),
        update(ABR, abr, retiring, lan),
        ack(ABR, original),
        ack(ROOT, abr, retiring, lan),
        update(ABR, spoke, island),
        update(ABR, broad, narrow, asbr),
        ack(ROOT, spoke, island),
        update(ABR, *second),
        ack(ROOT, *first, asbr, *second),
        update(RETIRING, forwarded),  # duplicate
        update(ABR, new),
        ack(ROOT, new),
        update(ROOT, cheaper),
        update(ABR, *gone),
        ack(ROOT, *gone),
        update(ROOT, old),  # stale
        ack(ABR, cheaper),
        request(ROOT, narrow, asbr),
        update(ABR, narrow, asbr),  # duplicate summaries
        ack(ROOT, narrow, asbr),
        packet(1, ROOT, hello(ABR)),
    ]


def crypto(sequence, sender=ABR, peer=ROOT):
    # Only the header and Hello body are in Packet Length. No digest is generated.
    return packet(1, sender, hello(peer), 2, struct.pack("!HBBI", 0, 9, 16, sequence))


def case_list(name, packets):
    return [dict(case_id=f"{name}-{i:02d}", category="round_trip",
                 source=dict(kind="constructed", rfc="RFC 2328 A.3, A.4, D", packet_index=i),
                 input=dict(encoding="hex", value=pdu.hex()), expect=dict(ok=True))
            for i, pdu in enumerate(packets)]


def other_inputs():
    plain = packet(1, ROOT, hello())
    damaged = plain[:12] + bytes([plain[12] ^ 1]) + plain[13:]
    password = packet(1, ROOT, hello(), 1, bytes.fromhex("0123456789abcdef"))
    trailer = bytes(16)  # length placeholder only
    return {
        "bounds-hello-no-neighbor": plain,
        "bounds-hello-one-neighbor": packet(1, ROOT, hello(RETIRING)),
        "trunc-header-20": plain[:20],
        "trunc-hello-mid": plain[:30],
        "neg-bad-version": bytes([3]) + plain[1:],
        "neg-bad-type": bytes([2, 6]) + plain[2:],
        "neg-checksum": plain[:28] + bytes([1]) + plain[29:],
        "normal-summary-lsa-type3": update(
            ABR, lsa(3, "10.79.0.0", ABR, addr(MASK) + struct.pack("!I", 8))),
        "normal-network-lsa": update(ABR, lsa(2, DR, ABR, addr(MASK) + addr(ABR) + addr(ROOT))),
        "p1-auth-null-rejects-bad-checksum": damaged,
        "p1-auth-simple-password-accepts": password,
        "p1-auth-simple-password-wrong-password": password,
        "p1-auth-md5-rejects-lower-sequence": crypto(3840) + trailer,
        "p1-auth-md5-length-mismatch": crypto(4096),
        "p1-auth-md5-fields-accepted-unverified": crypto(4096) + trailer,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare fixtures without writing")
    args = parser.parse_args()
    files = {"packets/lab.json": case_list("lab", lab()),
             "packets/auth.json": case_list("auth", [crypto(5100), crypto(6200, ROOT, ABR)])}
    # Preserve manually authored expectations and unrelated semantic cases.
    values = other_inputs()
    for name in ["packets/constructed.json", "semantics/p1.json"]:
        cases = json.loads((FIXTURES / name).read_bytes())
        for case in cases:
            if case["case_id"] in values:
                case["input"]["value"] = values.pop(case["case_id"]).hex()
        files[name] = cases
    if values:
        raise SystemExit(f"Missing cases: {sorted(values)}")
    for name, cases in files.items():
        path = FIXTURES / name
        if args.check:
            if json.loads(path.read_bytes()) != cases:
                raise SystemExit(f"Fixture drift in {name}")
        else:
            path.write_text(json.dumps(cases, indent=2, ensure_ascii=False) + "\n",
                            encoding="utf-8", newline="\n")
    print("Checked" if args.check else "Generated", "OSPFv2 lab, auth and boundary inputs")


if __name__ == "__main__":
    main()
