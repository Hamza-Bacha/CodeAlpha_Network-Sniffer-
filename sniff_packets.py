from scapy.all import sniff, IP, TCP, UDP, Raw, wrpcap
from colorama import Fore, init
from datetime import datetime

# Initialize colorama
init(autoreset=True)

# Store captured packets
captured_packets = []

def process_packet(packet):
    """Process each captured packet and display info."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    src_ip = packet[IP].src if IP in packet else "N/A"
    dst_ip = packet[IP].dst if IP in packet else "N/A"
    proto = "N/A"
    port = "N/A"

    # Detect protocol and port
    if TCP in packet:
        proto = "TCP"
        port = packet[TCP].dport
    elif UDP in packet:
        proto = "UDP"
        port = packet[UDP].dport

    # Colorized output
    print(
        f"{Fore.CYAN}{src_ip:<20} "
        f"{Fore.GREEN}{dst_ip:<20} "
        f"{Fore.YELLOW}{proto:<9} "
        f"{Fore.MAGENTA}{str(port):<8} "
        f"{Fore.WHITE}{timestamp}"
    )

    # Show payload if available
    if Raw in packet:
        try:
            payload = packet[Raw].load.decode(errors="ignore")
            print(f"{Fore.RED}[Payload]: {payload[:80]}...")
        except:
            print(f"{Fore.RED}[Payload]: <Non-decodable binary data>")

    # Save to list
    captured_packets.append(packet)

# Filter menu
print(f"{Fore.GREEN}Select packet capture filter:")
print(f"{Fore.CYAN}1{Fore.WHITE} → Capture all IP traffic")
print(f"{Fore.CYAN}2{Fore.WHITE} → Capture only TCP")
print(f"{Fore.CYAN}3{Fore.WHITE} → Capture only UDP")
print(f"{Fore.CYAN}4{Fore.WHITE} → Capture only HTTP")

choice = input(Fore.YELLOW + "Enter choice (1-4): ")

# Map choice to BPF filter
if choice == "1":
    bpf_filter = "ip"
elif choice == "2":
    bpf_filter = "tcp"
elif choice == "3":
    bpf_filter = "udp"
elif choice == "4":
    bpf_filter = "tcp port 80"
else:
    print(Fore.RED + "[!] Invalid choice, defaulting to all IP traffic.")
    bpf_filter = "ip"

# Capture amount menu
print(f"\n{Fore.GREEN}Capture limit options:")
print(f"{Fore.CYAN}1{Fore.WHITE} → Capture a fixed number of packets")
print(f"{Fore.CYAN}2{Fore.WHITE} → Capture indefinitely until stopped")

cap_mode = input(Fore.YELLOW + "Enter choice (1-2): ")

if cap_mode == "1":
    try:
        packet_count = int(input(Fore.YELLOW + "Enter number of packets to capture: "))
    except ValueError:
        print(Fore.RED + "[!] Invalid number, defaulting to 20 packets.")
        packet_count = 20
else:
    packet_count = 0  # Unlimited

# Header
print(f"\n{Fore.GREEN}[*] Sniffing packets with filter: {bpf_filter}")
if packet_count > 0:
    print(f"{Fore.GREEN}[*] Capture limit: {packet_count} packets\n")
else:
    print(f"{Fore.GREEN}[*] Capture limit: Unlimited (Press Ctrl+C to stop)\n")

print(f"{Fore.CYAN}{'Source IP':<20} {Fore.GREEN}{'Destination IP':<20} "
      f"{Fore.YELLOW}{'Protocol':<9} {Fore.MAGENTA}{'Port':<8} {Fore.WHITE}Timestamp")
print("-" * 80)

# Start sniffing
try:
    sniff(filter=bpf_filter, prn=process_packet, count=packet_count if packet_count > 0 else 0, store=False)
except PermissionError:
    print(Fore.RED + "[!] Run this script with sudo/admin privileges!")
    exit()
except KeyboardInterrupt:
    print(Fore.YELLOW + "\n[!] Capture stopped by user.")

# Save to PCAP
if captured_packets:
    wrpcap("captured_packets.pcap", captured_packets)
    print(f"\n{Fore.GREEN}[+] Saved captured packets to captured_packets.pcap")
else:
    print(Fore.RED + "[!] No packets captured.")
