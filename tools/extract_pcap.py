#!/usr/bin/env python3
"""Extract OSPF PDUs from a libpcap file into moonospf fixture JSON.

Optional development helper. The MoonBit library and CLI do not require Python.

Supply your own classic Ethernet pcap. The output can contain credentials,
addresses and other private data. Keep both files outside the repository.
Only the declared OSPF packet is saved, without any authentication trailer.
"""
import argparse
import json
import struct
from datetime import date
from pathlib import Path


def read_pcap(path):
    data = Path(path).read_bytes()
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        raise SystemExit("not a libpcap file: %s" % path)
    if len(data) < 24 or struct.unpack_from(endian + "I", data, 20)[0] != 1:
        raise SystemExit("expected an Ethernet libpcap global header")
    offset = 24
    packets = []
    while offset < len(data):
        if offset + 16 > len(data):
            raise SystemExit("truncated pcap record header")
        _, _, cap_len, _ = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        if cap_len > len(data) - offset:
            raise SystemExit("truncated pcap record")
        packets.append(data[offset:offset + cap_len])
        offset += cap_len
    return packets


def ospf_pdu(frame):
    if len(frame) < 34:
        return None
    if struct.unpack(">H", frame[12:14])[0] != 0x0800:
        return None
    ip = frame[14:]
    ihl = (ip[0] & 0x0F) * 4
    if ip[0] >> 4 != 4 or ihl < 20 or ip[9] != 89:
        return None
    if int.from_bytes(ip[6:8], "big") & 0x3fff:  # MF or nonzero fragment offset
        return None
    total = struct.unpack(">H", ip[2:4])[0]
    if total < ihl + 24 or total > len(ip):
        return None
    # Frames shorter than the 60-byte Ethernet minimum are padded; the padding
    # is not part of the OSPF PDU, so slice by the IP total length.
    pdu = ip[ihl:total]
    declared = struct.unpack(">H", pdu[2:4])[0]
    if not 24 <= declared <= len(pdu):
        return None
    trailer = pdu[19] if pdu[14:16] == bytes([0, 2]) else 0
    if len(pdu) != declared + trailer:
        return None
    return pdu[:declared]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    parser.add_argument("--origin", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--retrieved", type=date.fromisoformat, help="source acquisition date (YYYY-MM-DD)")
    args = parser.parse_args()

    output = Path(args.out).resolve()
    if output == Path(args.pcap).resolve() or (output.exists() and output.samefile(args.pcap)):
        parser.error("--out must not overwrite the source capture")
    if output.is_relative_to(Path(__file__).resolve().parents[1] / "fixtures"):
        parser.error("save local captures outside the default fixtures directory")
    if args.limit < 0:
        parser.error("--limit must be non-negative")
    packets = read_pcap(args.pcap)
    cases = []
    by_type = {}
    for index, frame in enumerate(packets):
        pdu = ospf_pdu(frame)
        if not pdu or len(pdu) < 24:
            continue
        if pdu[0] != 2:
            continue
        packet_type = pdu[1]
        by_type[packet_type] = by_type.get(packet_type, 0) + 1
        case = {
            "case_id": "ref-%s-p%02d" % (args.origin, index),
            "category": "reference",
            "checks": ["normal", "round-trip"],
            "source": {
                "kind": "pcap",
                "file": Path(args.pcap).name,
                "packet_index": index,
                "origin": args.origin,
            },
            "input": {"encoding": "hex", "value": pdu.hex()},
            "expect": {"ok": True},
        }
        if args.retrieved:
            case["source"]["retrieved"] = args.retrieved.isoformat()
        cases.append(case)
        if args.limit and len(cases) >= args.limit:
            break
    if not cases:
        raise SystemExit("no complete OSPFv2 PDUs found")
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(cases, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    print("packets: %d, ospf pdus: %d, by type: %s" % (len(packets), len(cases), by_type))


if __name__ == "__main__":
    main()
