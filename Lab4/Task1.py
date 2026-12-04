import struct
from scapy.all import rdpcap
from scapy.layers.bluetooth import ATT_Hdr
from scapy.layers.bluetooth4LE import BTLE

PCAP_FILE = "capture-3.pcap"
ACCESS_ADDR = 0x5030582C
LOG_HANDLE = 0x0032


def extract_log(pcap_path):
    # Read packets from pcap file
    packets = rdpcap(pcap_path)
    log_chunks = {}

    for pkt in packets:
        # Filter by connection access address and ATT notification opcode (0x1b)
        if not (pkt.haslayer(BTLE) and pkt[BTLE].access_addr == ACCESS_ADDR):
            continue
        if not (pkt.haslayer(ATT_Hdr) and pkt[ATT_Hdr].opcode == 0x1B):
            continue

        # Parsee handle (2 bytes) and sequence number (2 bytes) in little-endian
        payload = bytes(pkt[ATT_Hdr].payload)
        if len(payload) < 4:
            continue

        handle, seq = struct.unpack("<HH", payload[:4])
        if handle == LOG_HANDLE:
            # Save text chunk using seq as key to remove duplicates
            log_chunks[seq] = payload[4:].decode("utf-8", errors="replace")

    # Sort chunks by sequence number and join them
    return "".join(log_chunks[k] for k in sorted(log_chunks))


if __name__ == "__main__":
    print(extract_log(PCAP_FILE))