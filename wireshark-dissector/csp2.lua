-- SPDX-License-Identifier: MIT OR Apache-2.0

local csp2 = Proto("csp2", "Cubesat Space Protocol 2")
local f = {
    priority = ProtoField.uint8("csp2.priority", "Priority", base.DEC,
        {[0]="Critical", [1]="High", [2]="Normal", [3]="Low"}),
    source = ProtoField.uint16("csp2.source", "Source", base.DEC),
    destination = ProtoField.uint16("csp2.destination", "Destination", base.DEC),
    source_port = ProtoField.uint8("csp2.source_port", "Source port", base.DEC),
    destination_port = ProtoField.uint8("csp2.destination_port", "Destination port", base.DEC),
    flags = ProtoField.uint8("csp2.flags", "Flags", base.HEX),
    reserved = ProtoField.uint8("csp2.reserved", "Reserved", base.HEX, nil, 0x30),
    hmac = ProtoField.bool("csp2.hmac", "HMAC", 8, nil, 8),
    xtea = ProtoField.bool("csp2.xtea", "XTEA", 8, nil, 4),
    rdp = ProtoField.bool("csp2.rdp", "RDP", 8, nil, 2),
    crc = ProtoField.bool("csp2.crc", "CRC32C", 8, nil, 1),
    payload = ProtoField.bytes("csp2.payload", "Payload"),
    checksum = ProtoField.uint32("csp2.checksum", "CRC32C (unverified)", base.HEX),
    rdp_flags = ProtoField.uint8("csp2.rdp.flags", "RDP flags", base.HEX),
    rdp_seq = ProtoField.uint16("csp2.rdp.seq", "RDP sequence", base.DEC),
    rdp_ack = ProtoField.uint16("csp2.rdp.ack", "RDP acknowledgement", base.DEC),
}
csp2.fields = f
local malformed = ProtoExpert.new("csp2.malformed", "Malformed or truncated CSP2",
    expert.group.MALFORMED, expert.severity.ERROR)
csp2.experts = {malformed}

function csp2.dissector(buffer, pinfo, tree)
    pinfo.cols.protocol = "CSP2"
    pinfo.cols.info = "Malformed or truncated CSP2"
    local t = tree:add(csp2, buffer())
    local n = buffer:len()
    if n < 6 or n < buffer:reported_len() then
        t:add_proto_expert_info(malformed, "Incomplete CSP2 packet")
        return
    end
    -- Same layout as kiss::Packet::header: pri<<46 | dst<<32 | src<<18 |
    -- dport<<12 | sport<<6 | flags. A Lua number holds all 48 bits exactly.
    local header = buffer(0,6):uint64():tonumber()
    local priority = math.floor(header / 2^46)
    local dst = math.floor(header / 2^32) % 16384
    local src = math.floor(header / 2^18) % 16384
    local dport = math.floor(header / 2^12) % 64
    local sport = math.floor(header / 2^6) % 64
    local flags = header % 64
    t:add(f.priority, buffer(0,1), priority)
    t:add(f.destination, buffer(0,2), dst)
    t:add(f.source, buffer(2,2), src)
    t:add(f.destination_port, buffer(3,2), dport)
    t:add(f.source_port, buffer(4,2), sport)
    t:add(f.flags, buffer(5,1), flags)
    for _, name in ipairs({"reserved", "hmac", "xtea", "rdp", "crc"}) do
        t:add(f[name], buffer(5,1))
    end
    pinfo.cols.src = tostring(src)
    pinfo.cols.dst = tostring(dst)
    local crc = flags % 2 == 1
    local rdp = math.floor(flags / 2) % 2 == 1
    local trailers = (crc and 4 or 0) + (rdp and 5 or 0)
    if n < 6 + trailers then
        t:add_proto_expert_info(malformed, "Missing CSP2 CRC32C or RDP trailer")
        return
    end
    local payload_end = n
    if crc then
        payload_end = payload_end - 4
        t:add(f.checksum, buffer(payload_end,4))
    end
    if rdp then
        payload_end = payload_end - 5
        t:add(f.rdp_flags, buffer(payload_end,1))
        t:add(f.rdp_seq, buffer(payload_end+1,2))
        t:add(f.rdp_ack, buffer(payload_end+3,2))
    end
    if payload_end > 6 then
        t:add(f.payload, buffer(6,payload_end-6))
    end
    pinfo.cols.info = string.format("%d:%d -> %d:%d Priority=%d Flags=0x%02x Len=%d",
        src, sport, dst, dport, priority, flags, payload_end-6)
end

-- USER0 is explicitly CSP2 here; CSP1/ZMQ uses sll.ltype in csp-zmq.lua.
DissectorTable.get("wtap_encap"):add(wtap.USER0, csp2)
