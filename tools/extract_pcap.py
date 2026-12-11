#!/usr/bin/env python3
"""Extract OSPF PDUs from a libpcap file into moonospf fixture JSON.

Development-time helper only: it is run by the maintainer, its output is
committed as JSON, and the tool itself is not part of the published package.

The pcap files are the Wireshark SampleCaptures `ospf.cap` (Simple OSPF
initialization) and `ospf-md5.cap`. They are test *inputs*; no Wireshark code is
copied.
"""
import argparse
import json
import struct
import sys


def read_pcap(path):
    data = open(path, "rb").read()
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        raise SystemExit("not a libpcap file: %s" % path)
    offset = 24
    packets = []
    while offset + 16 <= len(data):
        _, _, cap_len, _ = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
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
    if ip[9] != 89:
        return None
    total = struct.unpack(">H", ip[2:4])[0]
    # Frames shorter than the 60-byte Ethernet minimum are padded; the padding
    # is not part of the OSPF PDU, so slice by the IP total length.
    pdu = ip[ihl:total]
    declared = struct.unpack(">H", pdu[2:4])[0]
    if declared <= len(pdu):
        return pdu[:declared]
    return pdu


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    parser.add_argument("--origin", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args()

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
        if args.limit and len(cases) >= args.limit:
            continue
        case = {
            "case_id": "ref-%s-p%02d" % (args.origin, index),
            "category": "reference",
            "checks": ["normal", "round-trip"],
            "source": {
                "kind": "pcap",
                "file": args.pcap.replace("\\", "/"),
                "packet_index": index,
                "origin": args.origin,
                "retrieved": "2026-12-09",
            },
            "input": {"encoding": "hex", "value": pdu.hex()},
            "expect": {"ok": True},
        }
        cases.append(case)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(cases, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    print("packets: %d, ospf pdus: %d, by type: %s" % (len(packets), len(cases), by_type))


if __name__ == "__main__":
    main()
