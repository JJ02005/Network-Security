from scapy.all import Dot11, Dot11CCMP, EAPOL, rdpcap

pkts = rdpcap("capture-3 (3).pcap")

# find eapol packets to spot msg 3 replay
for idx, p in enumerate(pkts):
  if p.haslayer(EAPOL):
    raw = bytes(p[EAPOL])
    rc = int.from_bytes(raw[9:17], "big")
    print(f"idx={idx} ta={p[Dot11].addr2} ra={p[Dot11].addr1} rc={rc}")

# replay happens at packet 352 towards this client
client = "3c:22:fb:d1:fe:f5"
idx_attacco = 352

prima = {}
dopo = {}

# grab non-retry ccmp frames from client and read PN
for idx, p in enumerate(pkts):
  if p.haslayer(Dot11CCMP) and p[Dot11].addr2 == client:
    # skip retries
    if p[Dot11].FCfield & 0x08:
      continue

    ccmp = p[Dot11CCMP]
    # build 48-bit packet number
    pn = (
        ccmp.PN0
        + (ccmp.PN1 << 8)
        + (ccmp.PN2 << 16)
        + (ccmp.PN3 << 24)
        + (ccmp.PN4 << 32)
        + (ccmp.PN5 << 40)
    )

    body = bytes(ccmp.data)
    # strip 8B LLC + 20B IP + 20B TCP header and 8B MIC trailer
    payload = body[48:-8]
    if len(payload) == 0:
      continue

    if idx < idx_attacco:
      prima[pn] = payload
    else:
      dopo[pn] = payload

# read known plaintext P1 and xor matching PNs (P2 = C1 ^ C2 ^ P1)
with open("expense-form.txt", "rb") as f:
  p1_file = f.read()

for pn in prima:
  if pn in dopo:
    c1 = prima[pn]
    c2 = dopo[pn]
    c1_xor_c2 = bytes([a ^ b for a, b in zip(c1, c2)])

    # slide over file offsets to align P1 with C1
    for off in range(len(p1_file) - len(c1_xor_c2) + 1):
      pezzo_p1 = p1_file[off : off + len(c1_xor_c2)]
      p2 = bytes([a ^ b for a, b in zip(c1_xor_c2, pezzo_p1)])
      if b"netsec{" in p2:
        print(f"PN={pn}, offset={off}:")
        print(p2.decode("utf-8", errors="ignore"))