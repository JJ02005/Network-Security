import socket
import threading

store = {}
store_lock = threading.Lock()


def handle_client(conn, addr):
    buffer = ""
    try:
        while True:
            data = conn.recv(1024)
            if not data:
                break

            buffer += data.decode('ascii')

            # process each complete line received in the TCP stream
            while '\n' in buffer:
                line, buffer = buffer.split('\n', 1)
                line = line.strip()
                if not line:
                    continue

                parts = line.split(' ', 1)
                cmd = parts[0].upper()
                response = "ERR\n"

                if cmd == "PING":
                    response = "PONG\n"

                elif cmd == "ECHO":
                    if len(parts) > 1:
                        response = f"{parts[1]}\n"

                elif cmd == "SET":
                    set_parts = line.split(' ', 2)
                    if len(set_parts) == 3:
                        key, value = set_parts[1], set_parts[2]
                        with store_lock:
                            store[key] = value
                        response = "OK\n"

                elif cmd == "GET":
                    if len(parts) > 1:
                        key = parts[1]
                        with store_lock:
                            val = store.get(key)
                        response = f"{val}\n" if val is not None else "NOT_FOUND\n"

                conn.sendall(response.encode('ascii'))

    except Exception as e:
        print(f"Error with {addr}: {e}")
    finally:
        conn.close()


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('0.0.0.0', 9001))
    server.listen()
    print("TCP server listening on port 9001...")

    try:
        while True:
            conn, addr = server.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("\nShutting down server.")
    finally:
        server.close()


if __name__ == "__main__":
    main()