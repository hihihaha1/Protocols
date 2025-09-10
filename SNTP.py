import socket
import struct
import threading
from datetime import datetime, timedelta

def create_sntp_packet(delay):
    current_time = datetime.utcnow() + timedelta(seconds=delay)
    ntp_time = int(current_time.timestamp()) + 2208988800
    packet = bytearray(48)
    packet[0] = (0 << 6) | (4 << 3) | 4 # Leap
    packet[1] = 1 # VN
    packet[2] = 4 # Mode
    packet[3] = 0xFA # Stratum
    packet[12:16] = b'LOCL' # Poll Interval
    struct.pack_into('!I', packet, 40, ntp_time + 18000)
    return packet

def handle_client(data, addr, server_socket, delay):
    print(f"Получен запрос от {addr}")
    response = create_sntp_packet(delay)
    server_socket.sendto(response, addr)
    print(f"Отправлен ответ на {addr}")

def start_server(port=123, delay=0):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server_socket:
        server_socket.bind(('0.0.0.0', port))
        print(f"Сервер запущен на порту {port} с задержкой {delay} секунд.")
        while True:
            data, addr = server_socket.recvfrom(48)
            threading.Thread(target=handle_client, args=(data, addr, server_socket, delay)).start()

if __name__ == "__main__":
    start_server(port=123, delay=7200)