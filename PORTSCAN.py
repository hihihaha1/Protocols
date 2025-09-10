import socket
import threading
import argparse
from queue import Queue

signatures = {
    b'^HTTP/': 'HTTP',
    b'^\x16\x03': 'HTTPS',
    b'^220 ': 'SMTP',
    b'^\+OK': 'POP3',
    b'^\* OK': 'IMAP',
    b'^\x24': 'DNS',
    b'^\x1c\x14': 'NTP'
}

def detect_protocol(port, data):
    if not data:
        return None
    for signature, protocol in signatures.items():
        try:
            if data.startswith(signature):
                return protocol
        except:
            continue
    return None


def scan_tcp_port(host, port, timeout=1):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((host, port))
            if result == 0:
                try:
                    if port == 80 or port == 443:
                        s.send(b'GET / HTTP/1.0\r\n\r\n')
                    elif port == 22:
                        s.send(b'SSH-2.0-PortScan\r\n')
                    data = s.recv(1024)
                    return ('TCP', port, detect_protocol(port, data))
                except:
                    return ('TCP', port, None)
    except:
        return None


def scan_udp_port(host, port, timeout=2):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)

            probes = {
                53: bytes.fromhex('000001000001000000000000076578616d706c6503636f6d0000010001'),  # DNS
                123: bytes.fromhex('1b') + bytes(47),  # NTP
                161: bytes.fromhex('302602010004067075626c6963a01902047fffffff020100020100300b300906052b060102010500'),
                # SNMP
            }

            probe = probes.get(port, b'PORTSCAN_PROBE')
            s.sendto(probe, (host, port))
            data, _ = s.recvfrom(1024)
            return ('UDP', port, detect_protocol(port, data))

    except socket.timeout:
        return ('UDP', port, "| Открыт, но не ответил") if port in probes else None
    except:
        return None


def worker(host, queue, results, scan_func):
    while not queue.empty():
        port = queue.get()
        result = scan_func(host, port)
        if result:
            results.append(result)
        queue.task_done()


def main():
    parser = argparse.ArgumentParser(description='Универсальный портсканер')
    parser.add_argument('host', help='IP адрес или хост для сканирования')
    parser.add_argument('-t', '--tcp', action='store_true', help='Сканировать TCP порты')
    parser.add_argument('-u', '--udp', action='store_true', help='Сканировать UDP порты')
    parser.add_argument('-p', '--ports', nargs=2, type=int, required=True,
                        help='Диапазон портов (начало конец)')
    parser.add_argument('-T', '--timeout', type=float, default=1.0,
                        help='Таймаут соединения (по умолчанию: 1 сек)')

    args = parser.parse_args()
    start_port, end_port = sorted(args.ports)
    results = []
    queue = Queue()

    print(f"Сканирование {args.host} ({start_port}-{end_port})...\n")

    for port in range(start_port, end_port + 1):
        queue.put(port)

    threads = []
    if args.tcp:
        for _ in range(50):
            t = threading.Thread(target=worker,
                                 args=(args.host, queue, results,
                                       lambda h, p: scan_tcp_port(h, p, args.timeout)))
            t.start()
            threads.append(t)

    if args.udp:
        for _ in range(20):
            t = threading.Thread(target=worker,
                                 args=(args.host, queue, results,
                                       lambda h, p: scan_udp_port(h, p, args.timeout)))
            t.start()
            threads.append(t)

    queue.join()
    for t in threads:
        t.join()

    if not results:
        print("Не найдено открытых портов")
    else:
        print("\nРезультаты:")
        print("-" * 40)
        for proto, port, service in sorted(results, key=lambda x: (x[0], x[1])):
            print(f"{proto:5} {port:5} {service if service else ''}")
        print("-" * 40)
        print(f"Найдено открытых портов: {len(results)}")


if __name__ == '__main__':
    main()