from scapy.all import ARP, Ether, srp, conf
import socket
import ssl

# Hide Scapy's extra print messages
conf.verb = 0

# ========== SETTINGS (change these for your network) ==========
TARGET_NETWORK = "192.168.1.0/24"   # your home Wi-Fi range
NETWORK_INTERFACE = "en0"           # Mac Wi-Fi = en0
PORTS_TO_SCAN = [21, 22, 80, 443, 445, 3389, 8080]
# ==============================================================


def find_live_devices(network, interface):
    """Ask every device on the network: 'Are you there?'"""
    print(f"[*] Looking for devices on {network}...")

    # Build an ARP "who's there?" packet and send it to everyone
    ask = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
    replies = srp(ask, timeout=2, iface=interface, verbose=False)[0]

    # Save each reply as {ip, mac}
    devices = []
    for sent, received in replies:
        devices.append({"ip": received.psrc, "mac": received.hwsrc})
    return devices


def find_open_ports(ip):
    """Try connecting to common ports. If it connects, the port is open."""
    open_ports = []
    socket.setdefaulttimeout(1)

    for port in PORTS_TO_SCAN:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        connected = sock.connect_ex((ip, port)) == 0
        sock.close()
        if connected:
            open_ports.append(port)

    return open_ports


def check_service(ip, port):
    """Connect and read what the service says about itself (banner)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(2)
        sock.connect((ip, port))

        if port == 443:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=ip)

        # Web ports need a small request before they reply
        if port in [80, 8080, 443]:
            sock.send(b"HEAD / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\n\r\n")

        banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()

        # Flag a few well-known outdated versions
        if "Microsoft-IIS/6.0" in banner or "Apache/2.2" in banner:
            return "VULNERABLE: outdated web server"
        if "SSH-2.0-OpenSSH_5" in banner:
            return "VULNERABLE: outdated SSH"
        if banner:
            return f"Running: {banner[:40]}..."
        return "Open, but no banner info"

    except Exception:
        return "Open, but couldn't read service info"
    finally:
        sock.close()


# ---------- Main program ----------
if __name__ == "__main__":
    print("=== Network & Vulnerability Scanner ===\n")

    devices = find_live_devices(TARGET_NETWORK, NETWORK_INTERFACE)
    print(f"\n[+] Found {len(devices)} live device(s).\n")

    for device in devices:
        ip = device["ip"]
        print(f"--- {ip}  (MAC: {device['mac']}) ---")

        open_ports = find_open_ports(ip)

        if not open_ports:
            print("  No common open ports found.")
        else:
            print(f"  Open ports: {open_ports}")
            for port in open_ports:
                print(f"    Port {port}: {check_service(ip, port)}")

        print("-" * 40)
