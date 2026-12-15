# backend/app/local_runtime/danie_flows/

> L2 | Parent: [Local runtime](../AGENTS.md)

DN-F01 through DN-F04 for `danie-flow-v1`. This package does not change the desktop migration chain, the counter v1 transcript, or the existing live-flow modules. The matching std-only crate is `frontend/src-tauri/danie-flow/` and is not a Cargo workspace member.

`codec.py` admits one length-prefixed frame. `source.py` aggregates fixture frames. `intake.py` stores admitted frames in a package-local SQLite file. `profile.py` builds the masked flow profile.

## Bounds

- At most 256 directional TCP/UDP tuples.
- Half-open window duration is 1 through 60,000 milliseconds. The source sampling constant is 5,000 milliseconds.
- A frame longer than 64 KiB (65,536 bytes) is `oversized`. T06 names a 128 KiB ceiling; this admission bound is stricter and still holds a full 256-tuple metadata frame.
- Local unicast addresses: 1 through 64. The unicast rule matches `live_flow_window.rs`.
- Pending intake queue: 4 frames per workspace and endpoint.
- SQLite sequences and availability timestamps fit in signed 64-bit integers. Larger envelope sequences are rejected at intake.

## Wire

Integers are big-endian. There is no payload field. `observed_bytes` is the admitted sum of captured frame lengths.

```
u32 total_len          # entire frame, including this field and the 32-byte MAC; must equal the buffer
4s  magic "DNFL"
u8  version = 1
u8  source_kind = 1    # endpoint_flow_v1
u8  coverage           # 0 unavailable, 1 observed_complete, 2 observed_partial
u8  reasons            # bitset below
16  workspace_id
16  endpoint_id
16  key_id             # not all zeros
u64 policy_revision    # nonzero
u64 engine_generation  # nonzero
u64 sequence
u32 interface_index    # nonzero
u8  local_count        # 1..=64
u16 tuple_count        # 0..=256
u64 interval_start_ms
u64 interval_end_ms
local_count times: u8 family (4 or 6) || address
tuple_count times, strictly increasing key:
    u8 src_family, u8 dst_family, u8 direction, u8 protocol,
    u16 src_port, u16 dst_port,
    u64 packet_count, u64 observed_bytes, u64 first_ms, u64 last_ms,
    src address, dst address
32  HMAC-SHA256
```

Direction is 1 inbound or 2 outbound. Protocol is 6 TCP or 17 UDP. Families must match. Exactly one side is in the local set, and the direction byte must agree. Tuple key order is source family, source address, source port, destination family, destination address, destination port, protocol, direction. `encode` sorts. `decode` rejects unsorted or duplicate keys.

Reason bits: `0x01` kernel loss, `0x02` truncated, `0x04` unsupported, `0x08` tuple overflow, `0x10` queue overflow, `0x20` clock gap, `0x40` source unconfirmed, `0x80` counter overflow. Complete coverage requires zero bits. Partial coverage requires at least one. Unavailable coverage requires zero bits and zero tuples. Any loss or truncation bit therefore cannot be encoded as complete.

The MAC key is 32 bytes and is not inside the frame. The MAC is HMAC-SHA256 over `danie-flow-v1\x00` concatenated with every frame byte except the MAC. The intake acknowledgement digest is SHA-256 of the entire frame. Both languages use this encoding. The golden frame for one outbound TCP tuple from `192.0.2.1:53000` to `198.51.100.1:443`, generation 2, sequence 1, window `[1000, 6000)`, key id `0c` repeated, HMAC key `00..1f`, is:

```
000000c0444e464c0101010010000000000040008000000000000001100000000000400080000000000000020c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000001000000000000000200000000000000010000000701000100000000000003e8000000000000177004c000020104040206cf0801bb0000000000000001000000000000008000000000000005dc00000000000005dcc0000201c633640114991705911208676599397c4a04254c31f2e9fa45a268467da66acf88f099ce
```

Admission checks structure and coverage before the MAC, then the MAC, then workspace, then generation. A valid frame for another workspace is `foreign_workspace`. A valid frame for another generation is `stale_generation`. An unknown or all-zero key id is `bad_key_id`.

## Source and profile

`source.py` reads fixture headers only. Non-IP frames and incomplete truncated headers do not become tuples. A false native flow permission returns `counter_only` when counter permission is present and `unavailable` otherwise, without reading frames and without a broader capture mode. Retirement returns `retired` and examines nothing. Capture modes are `none` and `narrow_metadata`.

Diversity features are `unique_remote_endpoints`, `new_remote_endpoints`, `tcp_tuples`, `udp_tuples`, `inbound_tuples`, `outbound_tuples`, and `distinct_remote_ports`. They are masked unless coverage is complete. Volume features count admitted tuples only. A complete empty window stores real zeros. Unavailable evidence stores nulls. Replay orders by endpoint and sequence, skips an identical digest, and rejects a contradictory digest. The prior remote set updates only from complete windows. Counter intervals stay on `endpoint_counter_v1` and are not added to `endpoint_flow_v1`.

The frozen feature-order digest is `13efef5c3bdd7cfdadaeeb9ebd16b70f14bbf115870b835e21ff5844098f362a`.

## Intake

`flow_frame` and `flow_session` live only in the SQLite file passed to `FlowIntake`. Submit writes a pending row before acknowledgement. The same bytes may be submitted again. Different bytes for the same sequence conflict and leave the stored bytes unchanged. A missing acknowledgement leaves `pending`. A wrong digest conflicts. The fifth pending frame increments `queue_overflow_count` and is not stored. Revocation refuses new intake and retires pending rows so they cannot commit. Already committed rows stay committed. Partial coverage is stored as partial. There is no command opcode and no payload column.

## DN-F05

Native BPF qualification is **BLOCKED**. `bpf_qualification()` returns `BLOCKED`. This package does not install a kernel filter, does not fall back to promiscuous or unfiltered capture, and does not treat fixture results as live capture evidence. DN-F05 remains blocked until two authorized Macs can run the separate narrow-BPF qualification.

[PROTOCOL]: Update this header on change, then check AGENTS.md
