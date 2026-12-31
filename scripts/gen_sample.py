#!/usr/bin/env python3
"""Generate a minimal CRC32-valid synthetic EVTX file for offline testing."""
import struct
import sys
import zlib

out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/sample.evtx"
buf = bytearray(4096 + 65536)

# File header "ElfFile\0"
buf[0:8] = b"ElfFile\x00"
struct.pack_into("<I", buf, 32, 128)   # header_size
struct.pack_into("<H", buf, 36, 1)     # minor_version
struct.pack_into("<H", buf, 38, 3)     # major_version
struct.pack_into("<H", buf, 40, 4096)  # header_block_size
struct.pack_into("<H", buf, 42, 1)     # chunk_count
struct.pack_into("<I", buf, 124, zlib.crc32(buf[0:120]) & 0xFFFFFFFF)

# Chunk header "ElfChnk\0" at offset 4096
c0 = 4096
buf[c0:c0 + 8] = b"ElfChnk\x00"
struct.pack_into("<Q", buf, c0 + 8, 1)     # first_event_record_number
struct.pack_into("<Q", buf, c0 + 16, 1)    # last_event_record_number
struct.pack_into("<Q", buf, c0 + 24, 1)    # first_event_record_id
struct.pack_into("<Q", buf, c0 + 32, 1)    # last_event_record_id
struct.pack_into("<I", buf, c0 + 40, 128)  # header_size

# Minimal BinXML event record at chunk offset 512 (EndOfStream body)
rp = c0 + 512
body = b"\x0f\x01\x01\x00\x00"  # FragmentHeader + EndOfStream
rec_size = 24 + len(body) + 4
buf[rp:rp + 4] = b"\x2a\x2a\x00\x00"
struct.pack_into("<I", buf, rp + 4, rec_size)
struct.pack_into("<Q", buf, rp + 8, 1)                      # EventRecordID
struct.pack_into("<Q", buf, rp + 16, 134431234560000000)    # FILETIME
buf[rp + 24:rp + 24 + len(body)] = body
struct.pack_into("<I", buf, rp + rec_size - 4, rec_size)

free_off = 512 + rec_size
struct.pack_into("<I", buf, c0 + 44, 512)       # last_event_record_data_offset
struct.pack_into("<I", buf, c0 + 48, free_off)  # free_space_offset
events_crc = zlib.crc32(buf[c0 + 512:c0 + free_off]) & 0xFFFFFFFF
struct.pack_into("<I", buf, c0 + 52, events_crc)
hdr_data = bytes(buf[c0:c0 + 120]) + bytes(buf[c0 + 128:c0 + 512])
struct.pack_into("<I", buf, c0 + 124, zlib.crc32(hdr_data) & 0xFFFFFFFF)

with open(out, "wb") as f:
    f.write(buf)
print(f"Wrote {len(buf)} bytes to {out}")
