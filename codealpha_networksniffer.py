from scapy.all import sniff, IP, TCP, UDP, Raw

def packet_callback(packet):
    print("=" * 60)

    if packet.haslayer(IP):
        ip_layer = packet[IP]
        proto_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
        proto_name = proto_map.get(ip_layer.proto, str(ip_layer.proto))
        print(f"[IP] {ip_layer.src} --> {ip_layer.dst}")
        print(f"Protocol: {proto_name}")

    if packet.haslayer(TCP):
        tcp_layer = packet[TCP]
        print(f"[TCP] Src Port: {tcp_layer.sport} --> Dst Port: {tcp_layer.dport}")

    if packet.haslayer(UDP):
        udp_layer = packet[UDP]
        print(f"[UDP] Src Port: {udp_layer.sport} --> Dst Port: {udp_layer.dport}")

    if packet.haslayer(Raw):
        payload = packet[Raw].load

        # Show only printable characters
        printable = ''.join([chr(b) if 32 <= b <= 126 else '.' for b in payload])
        
        # Truncate to avoid flooding the terminal
        print(f"Payload (printable): {printable[:200]}...")

    print("=" * 60)


if __name__ == "__main__":
    print("Starting packet sniffer... Press CTRL+C to stop.")
    sniff(prn=packet_callback, store=False)
