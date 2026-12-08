from scapy.all import Dot11, Dot11CCMP, EAPOL, rdpcap

pkts = rdpcap("capture-3 (3).pcap")

# inspect EAPOL frames to find where message 3 is replayed
for idx, p in enumerate(pkts):
    if p.haslayer(EAPOL):
        raw = bytes(p[EAPOL])
        rc = int.from_bytes(raw[9:17], "big")
        print(f"idx={idx} ta={p[Dot11].addr2} ra={p[Dot11].addr1} rc={rc}")

# message 3 replay occurs at packet index 352 (frame 353)
client = "3c:22:fb:d1:fe:f5"
attack_idx = 352

before = {}
after = {}

# collect non-retry CCMP frames from the client and extract their 48-bit PN
for idx, p in enumerate(pkts):
    if p.haslayer(Dot11CCMP) and p[Dot11].addr2 == client:
        # ignore retransmitted frames
        if p[Dot11].FCfield & 0x08:
            continue

        ccmp = p[Dot11CCMP]
        pn = (
            ccmp.PN0
            + (ccmp.PN1 << 8)
            + (ccmp.PN2 << 16)
            + (ccmp.PN3 << 24)
            + (ccmp.PN4 << 32)
            + (ccmp.PN5 << 40)
        )

        # remove 8B LLC + 20B IP + 20B TCP headers and 8B MIC trailer
        payload = bytes(ccmp.data)[48:-8]
        if not payload:
            continue

        if idx < attack_idx:
            before[pn] = payload
        else:
            after[pn] = payload

# load known plaintext P1 (expense-form.txt)
with open("expense-form.txt", "rb") as f:
    p1_file = f.read()

# match frames reusing the same PN and recover P2 = C1 ^ C2 ^ P1
for pn in before:
    if pn in after:
        c1 = before[pn]
        c2 = after[pn]
        c1_xor_c2 = bytes([a ^ b for a, b in zip(c1, c2)])

        # slide across file offsets to align P1 with the encrypted chunk
        for off in range(len(p1_file) - len(c1_xor_c2) + 1):
            p1_chunk = p1_file[off : off + len(c1_xor_c2)]
            p2 = bytes([a ^ b for a, b in zip(c1_xor_c2, p1_chunk)])
            if b"netsec{" in p2:
                print(f"PN={pn}, offset={off}:")
                print(p2.decode("utf-8", errors="ignore"))