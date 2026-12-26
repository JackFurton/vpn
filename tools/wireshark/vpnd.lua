-- Wireshark dissector for JackFurton/vpn wire protocol v1 (docs/protocol.md).
--
-- Usage:
--   tshark -X lua_script:tools/wireshark/vpnd.lua -d udp.port==55626,vpnd -r capture.pcap
--   wireshark -X lua_script:tools/wireshark/vpnd.lua capture.pcap
--
-- For interactive use, copy or symlink this file into Wireshark's personal
-- plugins directory (Help -> About Wireshark -> Folders -> Personal Lua Plugins),
-- then right-click a UDP packet -> Decode As... -> vpnd.

local vpnd = Proto("vpnd", "vpnd Tunnel Protocol v1")

local MSG_NAMES = {
    [1] = "Handshake Initiation",
    [2] = "Handshake Response",
    [3] = "Cookie Reply",
    [4] = "Transport Data",
}

local f_type      = ProtoField.uint8("vpnd.type", "Message Type", base.DEC, MSG_NAMES)
local f_reserved  = ProtoField.bytes("vpnd.reserved", "Reserved")
local f_sender    = ProtoField.uint32("vpnd.sender_index", "Sender Index", base.HEX)
local f_receiver  = ProtoField.uint32("vpnd.receiver_index", "Receiver Index", base.HEX)
local f_counter   = ProtoField.uint64("vpnd.counter", "Counter", base.DEC)
local f_ephemeral = ProtoField.bytes("vpnd.ephemeral", "Ephemeral Public Key")
local f_enc_stat  = ProtoField.bytes("vpnd.encrypted_static", "Encrypted Static Key (+ tag)")
local f_enc_ts    = ProtoField.bytes("vpnd.encrypted_timestamp", "Encrypted TAI64N Timestamp (+ tag)")
local f_enc_empty = ProtoField.bytes("vpnd.encrypted_empty", "Encrypted Empty (+ tag)")
local f_mac1      = ProtoField.bytes("vpnd.mac1", "MAC1")
local f_mac2      = ProtoField.bytes("vpnd.mac2", "MAC2")
local f_nonce     = ProtoField.bytes("vpnd.cookie_nonce", "Cookie Nonce (XChaCha20)")
local f_enc_cook  = ProtoField.bytes("vpnd.encrypted_cookie", "Encrypted Cookie")
local f_cook_tag  = ProtoField.bytes("vpnd.cookie_tag", "Cookie Auth Tag")
local f_ct        = ProtoField.bytes("vpnd.ciphertext", "Encrypted Inner IP Packet")
local f_tag       = ProtoField.bytes("vpnd.auth_tag", "Poly1305 Auth Tag")

vpnd.fields = {
    f_type, f_reserved, f_sender, f_receiver, f_counter,
    f_ephemeral, f_enc_stat, f_enc_ts, f_enc_empty,
    f_mac1, f_mac2, f_nonce, f_enc_cook, f_cook_tag,
    f_ct, f_tag,
}

local function matches_vpnd(buf)
    local len = buf:len()
    if len < 32 then
        return false
    end
    local msg_type = buf(0, 1):uint()
    if buf(1, 1):uint() ~= 0 or buf(2, 1):uint() ~= 0 or buf(3, 1):uint() ~= 0 then
        return false
    end
    if msg_type == 1 then
        return len == 148
    elseif msg_type == 2 then
        return len == 92
    elseif msg_type == 3 then
        return len == 64
    elseif msg_type == 4 then
        return len >= 32
    end
    return false
end

function vpnd.dissector(buf, pinfo, tree)
    if not matches_vpnd(buf) then
        return 0
    end

    local len = buf:len()
    local msg_type = buf(0, 1):uint()
    local name = MSG_NAMES[msg_type]

    pinfo.cols.protocol = "VPND"
    local subtree = tree:add(vpnd, buf(), "vpnd Tunnel Protocol v1, " .. name)
    subtree:add(f_type, buf(0, 1))
    subtree:add(f_reserved, buf(1, 3))

    if msg_type == 1 then
        local sender = buf(4, 4):le_uint()
        subtree:add_le(f_sender, buf(4, 4))
        subtree:add(f_ephemeral, buf(8, 32))
        subtree:add(f_enc_stat, buf(40, 48))
        subtree:add(f_enc_ts, buf(88, 28))
        subtree:add(f_mac1, buf(116, 16))
        subtree:add(f_mac2, buf(132, 16))
        pinfo.cols.info = string.format("Handshake Initiation, sender=0x%08x", sender)
    elseif msg_type == 2 then
        local sender = buf(4, 4):le_uint()
        local receiver = buf(8, 4):le_uint()
        subtree:add_le(f_sender, buf(4, 4))
        subtree:add_le(f_receiver, buf(8, 4))
        subtree:add(f_ephemeral, buf(12, 32))
        subtree:add(f_enc_empty, buf(44, 16))
        subtree:add(f_mac1, buf(60, 16))
        subtree:add(f_mac2, buf(76, 16))
        pinfo.cols.info = string.format("Handshake Response, sender=0x%08x, receiver=0x%08x", sender, receiver)
    elseif msg_type == 3 then
        local receiver = buf(4, 4):le_uint()
        subtree:add_le(f_receiver, buf(4, 4))
        subtree:add(f_nonce, buf(8, 24))
        subtree:add(f_enc_cook, buf(32, 16))
        subtree:add(f_cook_tag, buf(48, 16))
        pinfo.cols.info = string.format("Cookie Reply, receiver=0x%08x", receiver)
    elseif msg_type == 4 then
        local receiver = buf(4, 4):le_uint()
        local counter = buf(8, 8):le_uint64()
        local ct_len = len - 32
        subtree:add_le(f_receiver, buf(4, 4))
        subtree:add_le(f_counter, buf(8, 8))
        if ct_len > 0 then
            subtree:add(f_ct, buf(16, ct_len))
            pinfo.cols.info = string.format("Transport Data, receiver=0x%08x, counter=%s, len=%d", receiver, tostring(counter), ct_len)
        else
            pinfo.cols.info = string.format("Keepalive, receiver=0x%08x, counter=%s", receiver, tostring(counter))
        end
        subtree:add(f_tag, buf(len - 16, 16))
    end

    return len
end

-- Register for manual Decode As... without overriding Wireshark's WireGuard
-- dissector on UDP 51820.
local udp_table = DissectorTable.get("udp.port")
udp_table:add_for_decode_as(vpnd)
