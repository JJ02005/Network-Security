import socket
import struct
import zlib

# static XOR key recovered from capture
KEY = bytes.fromhex("139d53cbe5f004eb3b8b9e")

CMD_HANDLE = "0x0015"
UNLOCK_OPCODE = 0x01  # 0x01 = unlock, 0x02 = lock
INITIAL_COUNTER = 0x0300  # last seen in capture was 0x02cf


def xor_data(data, key):
    return bytes(b ^ k for b, k in zip(data, key))


def make_command_frame(opcode, counter, challenge):
    # frame layout: opcode (1B) + counter (2B LE) + challenge (4B) + crc32 (4B LE)
    payload = struct.pack("<BH", opcode, counter) + challenge
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    raw_frame = payload + struct.pack("<I", crc)
    return xor_data(raw_frame, KEY).hex()


def run_server():
    counter = INITIAL_COUNTER
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", 9101))
        srv.listen(5)
        print("Listening on 0.0.0.0:9101...")

        for _ in range(2):
            conn, addr = srv.accept()
            with conn:
                print(f"Connected: {addr[0]}:{addr[1]}")
                stream = conn.makefile("r")

                # read challenge notification and send encrypted unlock frame
                line = stream.readline().strip()
                if not line:
                    continue

                print(f"RX: {line}")
                challenge = bytes.fromhex(line.split()[2])

                frame_hex = make_command_frame(UNLOCK_OPCODE, counter, challenge)
                reply = f"WRITE {CMD_HANDLE} {frame_hex}\n"
                print(f"TX: {reply.strip()}")
                conn.sendall(reply.encode())

                # decrypt status notification from lock
                status_line = stream.readline().strip()
                if status_line:
                    print(f"RX: {status_line}")
                    enc_status = bytes.fromhex(status_line.split()[2])
                    dec_status = xor_data(enc_status, KEY)
                    print(f"Status: {hex(dec_status[0])}")

                counter += 1


if __name__ == "__main__":
    run_server()