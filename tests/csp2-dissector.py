#!/usr/bin/env python3
"""Offline CSP2 USER0 regression; pass the tshark executable as argv[1]."""
import pathlib
import struct
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]


def header(priority, source, destination, sport, dport, flags):
    return ((priority << 46) | (destination << 32) | (source << 18)
            | (dport << 12) | (sport << 6) | flags).to_bytes(6, "big")


cases = []
for values in [(0, 0, 0, 0, 0, 0), (3, 16383, 16383, 63, 63, 63)]:
    cases.append((header(*values) + b"abc" + (b"\x08\x12\x34\x56\x78" + b"\0" * 4
                  if values[-1] else b""), values, False, None))
for index, width in enumerate([2, 14, 14, 6, 6, 6]):
    for bit in range(width):
        values = [0] * 6
        values[index] = 1 << bit
        flags = values[-1]
        trailer = (b"\x04\x12\x34\x56\x78" if flags & 2 else b"")
        trailer += b"\0" * 4 if flags & 1 else b""
        cases.append((header(*values) + b"abc" + trailer, values, False, None))
for flags in [0, 1, 2, 3]:
    values = [2, 16, 1, 40, 1, flags]
    trailer = b"\x04\x12\x34\x56\x78" if flags & 2 else b""
    trailer += b"\0" * 4 if flags & 1 else b""
    cases.append((header(*values) + trailer, values, False, None))
for size in range(6):
    cases.append((b"\0" * size, None, True, None))
for flags in [1, 2, 3]:
    required = (4 if flags & 1 else 0) + (5 if flags & 2 else 0)
    for size in range(required):
        values = [2, 1234, 16383, 40, 14, flags]
        cases.append((header(*values) + b"\0" * size, values, True, None))
cases.append((header(2, 16, 1, 40, 1, 0) + b"a", None, True, 20))

with tempfile.TemporaryDirectory() as temp:
    capture = pathlib.Path(temp) / "csp2.pcap"
    with capture.open("wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 147))
        for packet, _, _, original in cases:
            output.write(struct.pack("<IIII", 1, 0, len(packet), original or len(packet)))
            output.write(packet)
    fields = ["csp2.priority", "csp2.source", "csp2.destination", "csp2.source_port",
              "csp2.destination_port", "csp2.flags", "csp2.payload", "csp2.malformed",
              "csp2.rdp.seq", "csp2.rdp.ack", "csp.priority"]
    command = [sys.argv[1], "-n", "-r", str(capture)]
    for plugin in ["csp-zmq.lua", "csp2.lua"]:
        command += ["-X", f"lua_script:{ROOT / 'wireshark-dissector' / plugin}"]
    command += ["-T", "fields"]
    for field in fields:
        command += ["-e", field]
    result = subprocess.run(command, text=True, capture_output=True, check=True)
    assert "Lua Error" not in result.stderr, result.stderr
    rows = result.stdout.splitlines()
    assert len(rows) == len(cases), result.stdout
    for row, (packet, values, malformed, _) in zip(rows, cases):
        columns = row.split("\t")
        assert len(columns) == len(fields), row
        assert bool(columns[7]) == malformed, row
        assert not columns[10], "CSP2 was decoded as CSP1: " + row
        if values:
            assert [int(value, 0) for value in columns[:6]] == list(values), row
        if not malformed:
            trailers = (4 if values[-1] & 1 else 0) + (5 if values[-1] & 2 else 0)
            expected_payload = "616263" if len(packet) > 6 + trailers else ""
            assert columns[6] == expected_payload, row
            if values[-1] & 2:
                assert columns[8:10] == ["4660", "22136"], row
    print(f"PASS: {len(cases)} CSP2 boundary/trailer/truncation cases, both plugins loaded")
