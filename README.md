# mini-ids

Tiny signature-based intrusion detection for pcaps and live traffic.

**Language:** Rust · **Interface:** CLI only · **Status:** planned

## MVP (v0.1)
- Simple rule format (proto, ports, content match)
- Read pcap or live interface, alert lines with the matching rule
- Stretch goal; build after packet-sniffer

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.
