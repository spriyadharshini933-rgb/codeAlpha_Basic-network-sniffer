from collections import deque
from datetime import datetime
from threading import Event, Lock, Thread

from scapy.all import sniff, get_if_list
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6

_MAX_PACKETS = 2000
_packets = deque(maxlen=_MAX_PACKETS)
_lock = Lock()
_stop_event = Event()
_thread = None
_running = False
_selected_interface = None
_last_error = None


def get_interfaces():
    """Return interface names exposed by Scapy/Npcap."""
    try:
        return list(get_if_list())
    except Exception:
        return []


def _packet_to_record(packet):
    source_ip = ""
    destination_ip = ""
    protocol = "OTHER"
    source_port = ""
    destination_port = ""

    if packet.haslayer(IP):
        ip_layer = packet[IP]
        source_ip = ip_layer.src
        destination_ip = ip_layer.dst
        protocol = "IP"
    elif packet.haslayer(IPv6):
        ip_layer = packet[IPv6]
        source_ip = ip_layer.src
        destination_ip = ip_layer.dst
        protocol = "IPv6"

    if packet.haslayer(TCP):
        protocol = "TCP"
        source_port = int(packet[TCP].sport)
        destination_port = int(packet[TCP].dport)
    elif packet.haslayer(UDP):
        protocol = "UDP"
        source_port = int(packet[UDP].sport)
        destination_port = int(packet[UDP].dport)
    elif packet.haslayer(ICMP):
        protocol = "ICMP"

    # Keep payload content out of the dashboard; show only a short packet summary.
    try:
        info = packet.summary()
    except Exception:
        info = "Packet summary unavailable"

    return {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
        "packet_size": len(packet),
        "info": info,
    }


def _capture_loop(interface):
    global _running, _last_error
    try:
        while not _stop_event.is_set():
            sniff(
                iface=interface,
                prn=_on_packet,
                store=False,
                timeout=1,
            )
    except Exception as exc:
        _last_error = str(exc)
    finally:
        _running = False


def _on_packet(packet):
    record = _packet_to_record(packet)
    with _lock:
        _packets.append(record)


def start_capture(interface=None):
    global _thread, _running, _selected_interface, _last_error

    if _running:
        return False, "Capture is already running."

    _stop_event.clear()
    _last_error = None
    _selected_interface = interface
    _running = True
    _thread = Thread(
        target=_capture_loop,
        args=(interface,),
        daemon=True,
        name="scapy-capture",
    )
    _thread.start()
    return True, "Packet capture started."


def stop_capture():
    _stop_event.set()


def get_packets():
    with _lock:
        return list(_packets)


def get_status():
    return {
        "running": _running,
        "interface": _selected_interface or "Default interface",
        "error": _last_error,
    }
