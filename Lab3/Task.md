For this first task I didn't write a standalone Python script, since the entire challenge could be solved directly using Wireshark and aircrack-ng.

To get started i opened capture-3.pcap in Wireshark and filtered the traffic with eapol || wlan.fc.protected == 1 to isolate the WPA2 handshakes and the encrypted data packets. Right away I noticed there were two different Access Points broadcasting the Acme-WiFi SSID (Ubiquiti_20:2c:90 and HewlettPacka_c6:fb:...). Checking what happened right after the authentication frames, I realized the Ubiquiti one was just a decoy, while only the HewlettPacka AP completed a valid 4-way handshake with the client Apple_c0:a4:ef (frames 136–139), followed by actual CCMP-encrypted traffic.

From the IT policy given in the challenge, I knew the password was simply Acme followed by six digits. Instead of saving a huge wordlist to disk, I generated the combinations on the fly and piped them directly into aircrack-ng against the Acme-WiFi ESSID:

python3 -c 'print("\n".join(f"Acme{i:06d}" for i in range(1000000)))' | aircrack-ng -w - -e "Acme-WiFi" capture-3.pcap


Once aircrack-ng found the passphrase (Acme668783), I went back to Wireshark, opened Edit → Preferences → Protocols → IEEE 802.11 → Decryption keys, and added Acme668783:Acme-WiFi as a wpa-pwd key. With the traffic finally decrypted in clear text, I filtered by http and checked the POST /api/notes request (frame 1573, sent from 192.168.10.47 to 10.0.0.80), where the netsec{...} flag was sitting right inside the payload.