# csp-tools

This is a Rust crate that contains some CLI tools for the [Cubesat Space
Protocol](https://en.wikipedia.org/wiki/Cubesat_Space_Protocol) (CSP). It can
also be used as a library for processing CSP and related protocols.

The tools included are:

- `cspdump`. A tool similar to `tcpdump`. It receives CSP packets from a ZMQ
  socket or a CAN interface and writes them to a PCAP file.

- `csp-iperf`. A tool similar to `iperf`. It sends CSP packets through a ZMQ
  socket, CAN interface or CSP 2 KISS device, expects a reply from a ping
  service, and measures throughput, RTT and lost packets.

- `csp-ping-server`. A tool that implements a ping service. It can be used in
  combination with `csp-iperf` to perform network performance measurements.

## K-FSW CSP 2 over KISS

`csp-kiss` works directly with a K-FSW Linux node's CSP PTY or its serial KISS
link. The original CAN/ZMQ tools below remain CSP 1 tools.

```bash
cargo build --locked --release --bin csp-kiss
target/release/csp-kiss --device /dev/pts/7 ping --node 1 --count 5
target/release/csp-kiss --device /dev/pts/7 ifstat --node 1 --interface KISS
target/release/csp-kiss --device /dev/pts/7 logs --node 1 --output logs.jsonl
target/release/csp-kiss --device /dev/pts/7 discover --nodes 1,2 --output nodes.jsonl
target/release/csp-kiss --device /dev/pts/7 dump --seconds 10 --pcap-file traffic.pcap
```

Rust 1.88 or newer is required. The serial source address defaults to 16 and
baud rate to 115200. Node addresses span 0..16383. Ping verifies the entire
reply and fails on loss. CMP statistics require a known interface name of at
most ten bytes; unknown interfaces time out. Only one process can own the
serial link at a time.

`logs` reads the last 1–32 K-FSW messages (`--count`, default 32), filtered by
`--min-level` (0 debug through 3 error). The node needs K-FSW log history and
its CSP log server with wire version 2, on port 16 unless overridden with
`logs --port`. Older nodes speak version 1 and do not answer. Each JSONL
capture contains start/log/end records. Check the final `complete` field:
packet loss, history that changed during the read, a node without free buffers
or without that log, or a timeout fails the command and leaves partial output;
`status_name` says which. `text_hex` retains the exact bytes; `text` decodes
UTF-8 with replacement. Reads do not consume the history. The global
`--timeout-ms` bounds the entire transfer.

A node whose `log_remote_format` parameter is 1 sends packages instead of
text. Their format strings are only in the node's image, so these records have
`"decoded":false`, no text, the raw bytes in `package_hex`, and the CRC32 of
the text in `text_crc32`. K-FSW's decoder turns them into text with the ELF
of the exact image:

```bash
jq -r 'select(.package_hex) | "\(.sequence) pkg=00000000:\(.package_hex) crc32=\(.text_crc32)"' \
    logs.jsonl | k-fsw/tools/ground/log-decode.py --elf zephyr.elf
```

`discover` pings an explicit list or `--range first:last`, then requests CMP
identity. Lists/ranges are limited to 64 unicast addresses and must exclude
the local source address and 16383. `--budget-ms` (default 5000) bounds the
whole run, while `--timeout-ms` bounds each exchange. Results distinguish
identified nodes, reachable nodes without identity, invalid ping replies,
no reply and nodes not queried before the deadline. An unanswered node does
not fail an otherwise complete inventory; an expired budget with remaining
nodes does. It follows configured CSP routes and does not implement IP ARP.

Both commands write JSON lines to stdout or an exclusive-create `--output`
file. Every record is flushed. Interrupted commands leave partial output
without a successful final marker. Neither command changes node clocks.

Dump sends nothing, records the node's outgoing traffic, and fails on an empty
capture. Trigger traffic through the node's console or configure HK beacons.
It writes a new PCAP with LINKTYPE_USER0 (147): each record contains the exact
CSP 2 header and payload, including any CSP checksum. KISS framing and the
outer checksum are removed after validation. Install the CSP2 Lua plugin below
to decode these captures.

`cargo test --locked` checks framing, CRCs, address bounds and CMP validation.
K-FSW's `tests/diagnostics-smoke.py` additionally exercises real native_sim PTYs.

## CSP echo benchmark

```bash
cargo build --locked --release --bin csp-iperf
target/release/csp-iperf --device /dev/pts/7 --dest-addr 1 \
  --packet-size 64 --tx-rate 640 --duration 10 --reply-timeout 1 --json
```

`--device` (alias `--kiss`) selects CSP 2 with both CSP and KISS CRC32C.
Without it, `--can` and the original `--zmq-tx-socket`/`--zmq-rx-socket`
options retain CSP 1. K-FSW's built-in ping service on port 1 is sufficient;
no extra server or clock synchronization is needed. The source defaults to
30 and must be unused. Broadcast addresses are rejected. CAN remains a CSP 1
transport, not a direct adapter to K-FSW's CSP 2 CAN interface.

Runs now stop after `--duration` (default 10 seconds) plus `--reply-timeout`
(default 1 second). This replaces the original unlimited run. Sizes include
CSP headers and CRC, but exclude transport framing. At least 16 payload bytes
are required for a random run ID and sequence. `--tx-rate` is offered CSP
bytes/second, not bits/second. `--rx-rate` instead derives a request rate from
`--reply-size`; a different reply size requires a correspondingly configured
`csp-ping-server`. The built-in K-FSW service echoes the request size.

Each unique reply must match both addresses, both ports, CRC mode, transaction
ID and the entire expected payload. RTT uses host monotonic time. Reordering
does not create loss, and duplicates do not increase throughput. Final loss
is sent minus unique replies within each request's timeout, including silence
and trailing loss. Late replies remain lost. `ignored` counts decoded replies
that fail matching; malformed transport frames and bad CRCs are discarded
before this counter. `late` and `duplicates` count received events.

The final JSON reports sent/received/lost, duplicates, reordering, late and
ignored replies, RTT milliseconds and actual CSP/payload byte rates. TX rate
uses the requested sending window; RX rates include the final drain interval
(`elapsed_seconds`). Transport escaping/framing is not part of those rates.
Progress goes to stderr. Exit status is 0 for no loss, 2 for measured loss,
and 1 for runtime/validation errors (CLI syntax errors also use 2).

Sending is paced without catch-up bursts. Actual rate can be lower than the
offered rate under link or host load. Runs are capped at one million requests
and one hour of sending; invalid/nonfinite rates fail before opening a device.
A send or receive I/O failure aborts the run instead of leaving worker threads
alive. These results are echo measurements, not a calibrated link-capacity
measurement. The PTY does not model physical serial baud limits.

Software regressions and the native/bench fixture live in the K-FSW application
branch: `tests/ground/test_csp_iperf.py`, `tests/csp-iperf-smoke.py`, and
`tests/hil/csp-iperf.robot`. Physical KISS and CAN verification remains pending.

## Wireshark dissector

`csp2.lua` decodes raw CSP2 USER0 captures; `csp-zmq.lua` retains the original
CSP1/ZMQ decoder. USER0 is explicitly assigned to CSP2, with no version guessing.

This repository also contains a Wireshark Lua dissector that can parse CSP and
RDP packets (in this context, RDP is the [reliable datagram
protocol](https://github.com/libcsp/libcsp/blob/develop/src/csp_rdp.c) used in
CSP for sequence controlled reliable delivery). The dissector can be installed
by running

```
just install-wireshark
```

Running this requires [just](github.com/casey/just).
The recipe creates the personal plugin directory and links both plugins from
this checkout. Restart Wireshark after installation.

Open an offline capture, or load the plugin explicitly without installation:

```bash
wireshark -r traffic.pcap
wireshark -X lua_script:wireshark-dissector/csp2.lua -r traffic.pcap
tshark -X lua_script:wireshark-dissector/csp2.lua -r traffic.pcap \
  -Y 'csp2.destination == 16383' -T fields \
  -e csp2.source -e csp2.destination -e csp2.destination_port -e csp2.payload
```

For live display, stream a fresh capture directly to Wireshark:

```bash
target/release/csp-kiss --device /dev/pts/7 dump --seconds 3600 --pcap-file - | \
  wireshark -X lua_script:wireshark-dissector/csp2.lua -k -i -
```

`-` writes only binary PCAP to stdout. Diagnostics and the final packet count
go to stderr. The header and packet bytes are flushed immediately. A broken
pipe stops capture successfully when the next write observes it; with no
traffic, capture ends at `--seconds`. Ordinary filenames still require a new
file and are never overwritten. An empty capture fails, including stream mode.
Wireshark can save the live capture through its normal capture-file controls.

Capture is passive and limited to traffic visible on the selected KISS
endpoint, typically the node's outgoing packets. It is not a whole-network
sniffer. Trigger traffic through a separate node console or configured beacons;
`csp-kiss` and another serial owner cannot share this endpoint.

Source, Destination, Protocol and Info columns show the CSP2 addresses, ports,
priority, flags and payload length. Fields can be added as custom columns.
Filters include `csp2.priority`, `csp2.source`, `csp2.destination`,
`csp2.source_port`, `csp2.destination_port`, `csp2.flags`, `csp2.reserved`,
`csp2.hmac`, `csp2.xtea`, `csp2.rdp`, `csp2.crc`, `csp2.payload`,
`csp2.checksum`, `csp2.rdp.flags`, `csp2.rdp.seq`, `csp2.rdp.ack` and
`csp2.malformed`. CRC32C is displayed without verification. The five-byte RDP
trailer and optional four-byte CRC32C are bounded before parsing; RDP session
analysis and HMAC/XTEA decoding are not implemented. Truncated packets receive
an expert error rather than guessed trailer fields.

Offline regression (no serial source required):

```bash
python3 tests/csp2-dissector.py /path/to/tshark
cargo test --locked --offline
```

There are also some recommended Wireshark coloring rules in
[wireshark-dissector/coloring-rules](./wireshark-dissector/coloring-rules). These
can be imported into Wireshark by going to "View > Coloring Rules..." and
clicking on "Import...".

## License

Licensed under either of

 * Apache License, Version 2.0
   ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license
   ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
