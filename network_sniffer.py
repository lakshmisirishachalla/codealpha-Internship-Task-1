from scapy.all import sniff, IP

print("=" * 50)
print("      CODEALPHA - BASIC NETWORK SNIFFER")
print("=" * 50)

packet_count = 0

def process_packet(packet):
    global packet_count
    packet_count += 1

    print("\n" + "=" * 50)
    print(f"Packet Number: {packet_count}")

    if packet.haslayer(IP):
        ip_layer = packet[IP]

        print(f"Source IP      : {ip_layer.src}")
        print(f"Destination IP : {ip_layer.dst}")
        print(f"Protocol       : {ip_layer.proto}")
        print(f"Packet Length  : {len(packet)} bytes")

        try:
            payload = bytes(packet.payload)
            print(f"Payload Size   : {len(payload)} bytes")
        except:
            print("Payload Size   : N/A")

    else:
        print("Non-IP Packet Detected")

print("\nCapturing 20 packets...\n")

sniff(prn=process_packet, count=20)

print("\n" + "=" * 50)
print("Packet Capture Completed Successfully")
print("=" * 50)