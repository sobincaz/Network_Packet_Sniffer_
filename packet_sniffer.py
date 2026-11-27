
import logging
from collections import defaultdict
from datetime import datetime

from scapy.all import sniff, IP, TCP, UDP

# =====================================
# PROJECT CONFIGURATION
# =====================================

INTERFACE = r"\Device\NPF_Loopback"
LOG_FILE = "network_log.txt"

# =====================================
# LOGGING CONFIGURATION
# =====================================

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(message)s",
    force=True
)

# =====================================
# TRAFFIC STATISTICS
# =====================================

stats = defaultdict(lambda: {
    "packets": 0,
    "bytes": 0
})


# =====================================
# PACKET PROCESSING
# =====================================

def process_packet(packet):

    if IP not in packet:
        return

    ip = packet[IP]

    protocol = "OTHER"
    source_port = 0
    destination_port = 0
    payload_length = 0

    # TCP packet
    if TCP in packet:

        protocol = "TCP"

        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

        payload_length = len(bytes(packet[TCP].payload))

    # UDP packet
    elif UDP in packet:

        protocol = "UDP"

        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

        payload_length = len(bytes(packet[UDP].payload))

    else:
        return

    packet_size = int(ip.len)

    # Update statistics
    stats[protocol]["packets"] += 1
    stats[protocol]["bytes"] += packet_size

    # Create packet summary
    message = (
        f"{protocol} | "
        f"{ip.src}:{source_port} -> "
        f"{ip.dst}:{destination_port} | "
        f"Packet Size: {packet_size} bytes | "
        f"Payload Length: {payload_length} bytes"
    )

    print(message)

    logging.info(message)


# =====================================
# DISPLAY STATISTICS
# =====================================

def display_statistics():

    print("\n========== NETWORK STATISTICS ==========")

    logging.info("========== NETWORK STATISTICS ==========")

    for protocol in ("TCP", "UDP"):

        packets = stats[protocol]["packets"]
        total_bytes = stats[protocol]["bytes"]

        summary = (
            f"{protocol}: Packets={packets}, "
            f"Total Bytes={total_bytes}"
        )

        print(summary)
        logging.info(summary)

    print("========================================")


# =====================================
# START PACKET SNIFFER
# =====================================

def start_sniffer():

    print("====================================")
    print("       PYTHON PACKET SNIFFER")
    print("====================================")

    print("Interface:", INTERFACE)
    print("Protocols: TCP and UDP")
    print("Log file:", LOG_FILE)
    print("Press CTRL+C to stop.\n")

    logging.info("Packet sniffer started.")

    try:

        sniff(
            iface=INTERFACE,
            filter="ip and (tcp or udp)",
            prn=process_packet,
            store=False
        )

    except KeyboardInterrupt:

        print("\nStopping packet sniffer...")

    except Exception as error:

        print("Capture error:", error)

    finally:

        display_statistics()

        print("\nLog saved to:", LOG_FILE)


# =====================================
# MAIN FUNCTION
# =====================================

if __name__ == "__main__":
    start_sniffer()
