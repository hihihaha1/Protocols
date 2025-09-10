import sys
import socket
import struct
import time
import re
import requests

stations = []

def validate_ip_address(ip):
    try:
        socket.inet_aton(ip)
        return True
    except socket.error:
        return False

def is_local_ip(ip):
    if ip.startswith("192.168.") or ip.startswith("10.") or re.match(r"^172\.(1[6-9]|2[0-9]|3[0-1])\.", ip):
        return True
    return False

def get_whois_info(ip):
    iana_server = "whois.iana.org"
    try:
        with socket.create_connection((iana_server, 43), timeout=2) as s:
            s.sendall(f"{ip}\r\n".encode())
            response = s.recv(4096).decode(errors='ignore')

        match = re.search(r"refer:\s*(\S+)", response, re.IGNORECASE)
        if match:
            whois_server = match.group(1).strip()
        else:
            whois_server = iana_server
    except Exception as e:
        print(f"Error whois.iana.org: {e}")
        return None

    try:
        with socket.create_connection((whois_server, 43), timeout=2) as s:
            s.sendall(f"{ip}\r\n".encode())
            response = b""
            while True:
                data = s.recv(4096)
                if not data:
                    break
                response += data
        return response.decode()
    except Exception as e:
        print(f"Error {whois_server}: {e}")
        return None

def get_coordinate(ip_finding):
    server = "https://2domains.ru/web-tools/geoip"
    try:
        response = requests.get(server, params={"ip": ip_finding}, timeout=2)
        response.raise_for_status()
        data = response.text

        latitude_match = re.search(r'id="latitude".*?>(.*?)<', data)
        longitude_match = re.search(r'id="longitude".*?>(.*?)<', data)

        latitude = latitude_match.group(1)
        longitude = longitude_match.group(1)

        cord_tuple = (latitude, longitude)
        stations.append(cord_tuple)
        return cord_tuple

    except requests.RequestException as e:
        print(f"Ошибка при запросе: {e}")
        return None

def parse_whois_info(info):
    netname = None
    as_number = None
    country = None
    for line in info.splitlines():
        line = line.strip()
        if line.startswith("netname:"):
            netname = line.split(":")[1].strip()
        elif line.startswith("origin:"):
            as_number = line.split(":")[1].strip()
        elif line.startswith("country:"):
            country = line.split(":")[1].strip().upper()
        elif line.startswith("descr:"):
            if not netname:
                netname = line.split(":")[1].strip()
        elif line.startswith("OrgName:"):
            if not netname:
                netname = line.split(":")[1].strip()
        elif line.startswith("aut-num:"):
            if not as_number:
                as_number = line.split(":")[1].strip()
        elif line.startswith("route:"):
            if not netname:
                netname = line.split(":")[1].strip()
    return netname, as_number, country


def create_icmp_packet(seq):
    checksum = 0
    header = struct.pack("bbHHh", 8, 0, checksum, 1, seq)
    data = struct.pack("d", time.time())
    checksum = calc_checksum(header + data)
    header = struct.pack("bbHHh", 8, 0, socket.htons(checksum), 1, seq)
    return header + data


def calc_checksum(source):
    count_to = (len(source) // 2) * 2
    sum = 0
    count = 0
    while count < count_to:
        sum += (source[count + 1] << 8) + source[count]
        count += 2
    if count_to < len(source):
        sum += source[-1]
    sum = (sum >> 16) + (sum & 0xffff)
    sum += (sum >> 16)
    return ~sum & 0xffff


def traceroute(dest_addr, max_hops=30, timeout=1):
    port = 33434
    icmp = socket.getprotobyname('icmp')
    ttl = 1
    while ttl <= max_hops:
        recv_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, icmp)
        send_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, icmp)
        send_socket.setsockopt(socket.SOL_IP, socket.IP_TTL, ttl)
        recv_socket.bind(("", port))
        recv_socket.settimeout(timeout)

        packet = create_icmp_packet(ttl)
        send_socket.sendto(packet, (dest_addr, port))
        send_socket.close()

        curr_addr = None
        try:
            recv_packet, addr = recv_socket.recvfrom(512)
            curr_addr = addr[0]
            icmp_header = recv_packet[20:28]
            icmp_type, _, _, _, _ = struct.unpack("bbHHh", icmp_header)
            if icmp_type not in [0, 11]:
                curr_addr = None
        except socket.timeout:
            curr_addr = None
        except socket.error as e:
            print(f"Socket error: {e}")
        finally:
            recv_socket.close()

        if curr_addr is not None:
            yield curr_addr
        else:
            yield "*"
        ttl += 1
        if curr_addr == dest_addr:
            break

def main():
    if len(sys.argv) != 2:
        print("Usage: python traceroute.py <IP>")
        return
    dest = sys.argv[1]
    if not validate_ip_address(dest):
        try:
            dest = socket.gethostbyname(dest)
        except socket.error:
            print(f"{sys.argv[1]} is invalid")
            return

    if is_local_ip(dest):
        print("Address is local. Traceroute completed")
        return

    print(f"Tracing route to {dest}...\n")
    for i, addr in enumerate(traceroute(dest), 1):
        print(f"{i}. {addr}")
        if addr == "*":
            print("\r\n")
            continue
        if addr.startswith("192.168.") or addr.startswith("10.") or re.match(r"^172\.(1[6-9]|2[0-9]|3[0-1])\.", addr):
            print("local\r\n")
            continue
        whois_info = get_whois_info(addr)
        get_coordinate(addr)
        if whois_info:
            netname, as_number, country = parse_whois_info(whois_info)
            info = []
            if netname:
                info.append(netname)
            if as_number:
                info.append(as_number)
            if country:
                info.append(country)
            print(", ".join(info) + "\r\n")
        else:
            print("No whois data available\r\n")
    print("Traceroute completed")

if __name__ == "__main__":
    main()
