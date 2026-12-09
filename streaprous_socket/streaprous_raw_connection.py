#
# Copyright (C) 2026 pdnguyen of HCMC University of Technology VNU-HCM.
# All rights reserved.
# This file is part of the CO3093/CO3094 course,
# and is released under the LICENSE. Please see the LICENSE
# file that should have been included as part of this package.
#
# StreapRous release
#
# The authors hereby grant to Licensee personal permission to use
# and modify the Licensed Source Code for the sole purpose of studying
# while attending the course
#

"""
StreapRous Raw Connection Library
A library for handling TCP connections with raw sockets.
Based on raw_connection_server.py implementation.
Provides connection management, send/receive functionality using raw sockets.
"""

import socket
import struct
import sys
import threading
import time
import queue
from collections import namedtuple, OrderedDict
from random import Random, randint

import netifaces
from dataclasses import dataclass
from enum import Enum


MSS = 1460       # Leave room for IP/TCP headers within 1500B MTU
MAX_RECV_BUFFER_BYTES = 65535
DEFAULT_TCP_WINDOW_BYTES = 65535    # Max 16-bit TCP window size

INITIAL_SEC = 1.0
MIN_SEC = 1.0
MAX_SEC = 60.0
RTT_EWMA_ALPHA = 0.125              # estimated_rtt smoothing factor
RTT_EWMA_BETA = 0.25                # dev_rtt smoothing factor

INITIAL_CWND_SEGMENTS = 2
CUBIC_C = 0.4      
CUBIC_BETA = 0.7 

DEFAULT_CLOCK_GRANULARITY_G = 0.1
PROBE_K_FACTOR = 4.0

def calculate_pto(
        rtt: float,
        g: float = DEFAULT_CLOCK_GRANULARITY_G,
        k: float = PROBE_K_FACTOR,
        min_pto: float = MIN_SEC,
        max_pto: float = MAX_SEC,
) -> float:
    calculated_pto = rtt + max(g, k * (rtt/2.0))
    return max(min_pto, min(calculated_pto, max_pto))

# Import streaprout packet dispatcher functions
from .streaprous_packet_dispatcher import (
    start_packet_dispatcher,
    stop_packet_dispatcher,
    get_packet_queue,
    remove_packet_queue,
    _packet_dispatcher_lock,
    _SYN_KEY,
)


class CongestionState(Enum):
    SLOW_START = "SLOW_START"
    CONGESTION_AVOIDANCE = "CONGESTION_AVOIDANCE"
    FAST_RECOVERY = "FAST_RECOVERY"

    
# Connection structure 
# This structure holds connection and its state information
conn_struct = namedtuple('conn_struct', [
    'client_ip',
    'client_port',
    'server_ip',
    'server_port',
    'state',
    'server_seq',
    'client_seq',
    'expected_final_ack',
    'last_activity',
    'window_size',
])


# Global table to manage multiple connection
# The mapping include {key: value} as { (client_ip, client_port): conn_struct }
connections = {}
connections_lock = threading.Lock()

# Management structure to serialize the 3-way handshake
# Each hand shake is manage by a unique ID client_key
# including client_ip client_port
handshake_lock = threading.Lock()
handshake_in_progress = {}


# Default raw port listener
DEFAULT_LISTEN_IP = "0.0.0.0"
DEFAULT_LISTEN_PORT = 22239
DEFAULT_INTERFACE_NAME = "lo0"

def register_keep_port_alive(listen_ip="0.0.0.0", listen_port=22239, retry_interval=10):
    """
    Periodically register and maintain TCP port.
    Retry registration whenever binding/listening fails.
    Never accept incoming connections.
    
    Args:
        listen_ip: IP address to bind to (default: "0.0.0.0")
        listen_port: Port to bind to (default: 22239)
        retry_interval: Seconds to wait before retrying after failure (default: 10)
    
    Returns:
        threading.Thread: The background thread running the port keep-alive
    """
    def _keep_alive():
        print(f"[Streap_raw]  Start port keep-alive thread for {listen_ip}:{listen_port}")
        attempt = 0
        while True:
            attempt += 1
            standard_sock = None

            try:
                print(f"[Streap_raw] register_keep_port_alive: Attempt #{attempt} - Create socket...")
                standard_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                standard_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

                print(f"[Streap_raw] register_keep_port_alive: Bind to {listen_ip}:{listen_port}...")
                standard_sock.bind((listen_ip, listen_port))
                
                print(f"[Streap_raw] register_keep_port_alive: Listen on port {listen_port}...")
                standard_sock.listen(0)  # No backlog, we won't accept connections
                print(f"[Streap_raw] register_keep_port_alive: Done port {listen_port} registration.")

                # Keep socket alive until an error occurs.
                while True:
                    time.sleep(3600)
            except Exception as e:
                print(f"[Streap_raw] register_keep_port_alive: Fail port registration with error {e}")
            finally:
                if standard_sock:
                    print(f"[Streap_raw] register_keep_port_alive: Close socket...")
                    standard_sock.close()

            print(f"[Streap_raw] register_keep_port_alive: Retry port registration in {retry_interval}s... (attempt #{attempt + 1})")
            time.sleep(retry_interval)
    
    print(f"[Streap_raw] register_keep_port_alive: Starting background thread for port {listen_port}")
    thread = threading.Thread(target=_keep_alive, daemon=True, name=f"port-keep-alive-{listen_port}")
    thread.start()
    print(f"[Streap_raw] register_keep_port_alive: Thread started (name={thread.name})")
    return thread


def checksum(msg):
    """Calculates a checksum and returns computed values.

    Args:
         msg message data
    """
    if len(msg) % 2 == 1:
        msg += b'\x00'
    s = 0
    for i in range(0, len(msg), 2):
        w = struct.unpack('!H', msg[i:i+2])[0]
        s += w
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return ~s & 0xffff


def build_tcp_packet(src_ip, dest_ip, src_port, dst_port, seq, ack_seq, syn=0, ack=0, fin=0, window = DEFAULT_TCP_WINDOW_BYTES):
    """Stitches a structurally flawless 20-byte TCP header.

    Args:
         src_ip    Source IP address
         dest_ip   Destination IP address
         src_port  Source port
         dst_port  Destination port
         seq       Sequence number
         ack_seq   ACK for sequence
         syn=0     SYN flag
         ack=0     ACK flag
         fin=0     FIN flag
    """
    flags = (ack << 4) + (syn << 1) + fin
    offset_res = (5 << 4) + 0  # 20 bytes data offset (5 * 4)
    # window = 5840
    urg_ptr = 0
    draft_checksum = 0

    # Build a draft (20 byte) header with no checksum
    tcp_header_temp = struct.pack('!HHLLBBHHH',
        src_port, dst_port, seq, ack_seq,
        offset_res, flags, window, draft_checksum, urg_ptr
    )
    
    # Build addressing-header
    address_header = struct.pack('!4s4sBBH',
        socket.inet_aton(src_ip), socket.inet_aton(dest_ip),
        0, socket.IPPROTO_TCP, len(tcp_header_temp)
    )
    
    # Calculate mathematical checksum integer
    tcp_checksum = checksum(address_header+ tcp_header_temp)
    
    # Build the final TCP packet
    tcp_header = struct.pack('!HHLLBBHHH',
        src_port, dst_port, seq, ack_seq,
        offset_res, flags, window, tcp_checksum, urg_ptr
    )
    
    return tcp_header


def build_ip_header(src_ip, dest_ip, protocol, payload_len):
    """Builds a structurally flawless 20-byte IP header.

    Args:
         src_ip       Source IP address
         dest_ip      Destination IP address
         protocol     Protocol number
         payload_len  Payload length
    """
    version_ihl = (4 << 4) | 5  # Version 4, IHL 5 (20 bytes)
    tos = 0
    total_len = 20 + payload_len  # IP header + payload

    # TODO: We draft with no-fragment package
    #       Full implementation must include fragment
    #       handling function
    identification = 0x1234
    flags_fragment = 0x4000
    flags_offset = 0 
    ttl = 64
    draft_checksum = 0
    
    # Build draft header with no checksum
    ip_header_temp = struct.pack('!BBHHHBBH4s4s',
        version_ihl, tos, total_len, identification,
        flags_offset, ttl, protocol, draft_checksum,
        socket.inet_aton(src_ip), socket.inet_aton(dest_ip)
    )
    
    # Calculate the checksum
    ip_checksum = checksum(ip_header_temp)
    
    # Build the final IP header
    ip_header = struct.pack('!BBHHHBBH4s4s',
        version_ihl, tos, total_len, identification,
        flags_offset, ttl, protocol, ip_checksum,
        socket.inet_aton(src_ip), socket.inet_aton(dest_ip)
    )
    
    return ip_header


def send_tcp_data_segment(s, src_ip, dest_ip, src_port, dst_port, seq, ack_seq, payload, window):
    """Assembles and transmits a single TCP segment containing data payload.

    Args:
         src_ip       Source IP address
         dest_ip      Destination IP address
         src_port     Source port
         dst_port     Destination port
         seq          Sequence number
         ack_seq      ACK for sequence
         syn          SYN flag
         ack          ACK flag
         payload      Payload

    """

    # TODO: Hardcode for fast data pushing
    #       The setting PSH + ACK
    #       need to modify in full schema
    flags = 0x18
    offset_res = (5 << 4) + 0
    # window = 5840
    urg_ptr = 0
    draft_checksum = 0
    
    # Build draft header with no checksum
    tcp_header_temp = struct.pack('!HHLLBBHHH',
        src_port, dst_port, seq, ack_seq,
        offset_res, flags, window, draft_checksum, urg_ptr
    )
    
    tcp_len = len(tcp_header_temp) + len(payload)
    pseudo = struct.pack('!4s4sBBH',
        socket.inet_aton(src_ip), socket.inet_aton(dest_ip),
        0, socket.IPPROTO_TCP, tcp_len
    )

    # Calculate the checksum    
    tcp_checksum = checksum(pseudo + tcp_header_temp + payload)

    # Build the full TCP packet header    
    tcp_header = struct.pack('!HHLLBBHHH',
        src_port, dst_port, seq, ack_seq,
        offset_res, flags, window, tcp_checksum, urg_ptr
    )

    # Build the full IP packet header     
    ip_header = build_ip_header(src_ip, dest_ip, socket.IPPROTO_TCP, len(tcp_header) + len(payload))

    # Build the full packet header     
    full_packet = ip_header + tcp_header + payload

    # Send packet
    print(f"[Streap_raw] send_tcp_data_segment: seq={seq}, ack_seq={ack_seq}, payload_len={len(payload)}, flags=0x{flags:02x}")
    print(f"[Streap_raw] send_tcp_data_segment: TCP header seq={seq}, ack_seq={ack_seq}, flags=0x{flags:02x}")
    s.sendto(full_packet, (dest_ip, 0))
    
    return len(payload)


def clean_expired_connections(timeout=60):
    """Background thread to clean up stale or timed-out connections.

    Args:
         timeout Time expiration for clean-up working
    """
    while True:
        time.sleep(10)
        now = time.time()
        with connections_lock:
            expired = [k for k, session in connections.items() if now - session.last_activity > timeout]
            for k in expired:
                print(f"[Streap_raw] clean_expired_connections: Session [{k[0]}:{k[1]}] Connection timed out ({timeout}s inactivity). Remove connection.")
                del connections[k]
                recv_buffers.pop(k, None)
        for k in expired:
            remove_packet_queue(k)


def create_raw_socket() -> socket.socket:
    """
    Create a raw socket for TCP protocol. The raw socket requires root privileges.
    It is raw with listen all packet for incoming port.
    
    Returns:
        Raw socket object
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

        # TODO: port listener need to be post-procesed later
        #       raw_socket ignore the transport protocol deatails

        print(f"[Streap_raw] Create raw socket binding for 0.0.0.0 listening")
        return sock
    except PermissionError:
        print("Error: Root privileges required (sudo).")
        sys.exit(1)
    except OSError as e:
        print(f"Error creating raw socket: {e}")
        sys.exit(1)


def get_interface_ip(interface_name: str = None) -> str:
    """
    Get the IPv4 address of a network interface.
    
    Args:
        interface_name: Network interface name (e.g., 'enp0s8', 'eth0', 'en0')
                        If None, tries to find the default route interface.
    
    Returns:
        IPv4 address string
    """
    try:
        if interface_name:
            addrs = netifaces.ifaddresses(interface_name)
            if netifaces.AF_INET in addrs:
                return addrs[netifaces.AF_INET][0]['addr']
        else:
            # Try to get default route interface
            gateways = netifaces.gateways()
            default_gateway = gateways.get('default', {}).get(netifaces.AF_INET)
            if default_gateway:
                iface = default_gateway[1]
                addrs = netifaces.ifaddresses(iface)
                if netifaces.AF_INET in addrs:
                    return addrs[netifaces.AF_INET][0]['addr']
    except Exception:
        pass
    
    # Fallback: try to get any non-loopback IP
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def accept(s: socket.socket, listen_ip: str, listen_port: int, interface_name: str = None) -> conn_struct:
    """
    Accept a new connection by performing the 3-way handshake using raw sockets.
    Returns a conn_struct tuple for the established connection.
    Handshakes are serialized to ensure only one 3-way handshake is processed at a time.
    
    Args:
        s: Raw socket
        listen_ip: Server IP to listen on (e.g., '0.0.0.0')
        listen_port: Server port to listen on
        interface_name: Network interface name for sending packets (optional)
    
    Returns:
        conn_struct: Established connection information
    """
    # Start packet dispatcher for this port
    start_packet_dispatcher(s, listen_port)
    
    # Get actual source IP for sending packets
    if listen_ip == "0.0.0.0":
        send_ip = get_interface_ip(interface_name)
        print(f"[Streap_raw] accept: listen_ip=0.0.0.0, using send_ip={send_ip} for outgoing packets")
    else:
        send_ip = listen_ip
    
    client_ip = None
    client_port = None

    print(f"[Streap_raw] accept: Waiting for incoming connections on {listen_ip}:{listen_port} (send_ip={send_ip})...")
    try:
        while True:
            # Get packet from dispatcher queue (for SYN packets)
            syn_q = get_packet_queue(_SYN_KEY)
            try:
                packet, addr = syn_q.get(timeout=1.0)
                print(f"[Streap_raw] accept: Got packet from SYN queue")
            except queue.Empty:
                continue

            # Extract IP Header Length
            ihl = (packet[0] & 0x0F) * 4
            tcp_packet = packet[ihl:]
            
            if len(tcp_packet) < 20:
                continue

            # Unpack the received TCP header
            tcph = struct.unpack('!HHLLBBHHH', tcp_packet[:20])
            src_port, dest_port, pkt_seq, pkt_ack, flags, outer_pkt_window = (
                tcph[0],
                tcph[1],
                tcph[2],
                tcph[3],
                tcph[5],
                tcph[6],
            )

            # Bypass non-listen port
            if dest_port != listen_port:
                continue

            syn_flag = (flags & 0x02) >> 1
            ack_flag = (flags & 0x10) >> 4
            rst_flag = (flags & 0x04) >> 2
            fin_flag = (flags & 0x01)

            # Build client_key from client IP and client port
            client_ip = socket.inet_ntoa(packet[12:16])
            client_port = src_port
            client_key = (client_ip, client_port)
            print(f"\n[Streap_raw] accept: Receiv packet from Client ({client_ip}:{client_port}) (Seq={pkt_seq}, SYN={syn_flag}, ACK={ack_flag})")

            # Create queue for each connection associated 
            # with tupple client_key=(client_ip, client_port)
            with connections_lock:
                exists = client_key in connections
                if not (syn_flag == 1 and ack_flag == 0) and not exists:
                    continue
            q = get_packet_queue(client_key)
            print(f"[Streap_raw] accept: Createet per-connection queue for {client_key}")
            with connections_lock:
                # Declare initialized session if not available
                if client_key not in connections:
                    connections[client_key] = conn_struct(
                        client_ip=client_ip,
                        client_port=client_port,
                        server_ip=send_ip,
                        server_port=listen_port,
                        state="LISTEN",
                        server_seq=0,
                        client_seq=0,
                        expected_final_ack=0,
                        last_activity=time.time(),
                        window_size=outer_pkt_window,
                    )
                session = connections[client_key]

                        
            # Perform 3 handshake step
            # STEP 1: Obtain client SYN 
            if syn_flag == 1 and ack_flag == 0:
                if session.state in ("SYN_RCVD", "ESTABLISHED"):
                    continue
                print(f"\nHandshake1: Received SYN from Client ({client_ip}:{client_port}) (Seq={pkt_seq})")

                server_seq = randint(0, 0xFFFF)
               
                # Quick duplicate handshake check (fast, no heavy operations)
                with handshake_lock:
                    if handshake_in_progress.get(client_key, False):
                        print(f"[Streap_raw] accept: Handshake already in progress for {client_ip}:{client_port}, dropping SYN")
                        continue
                    handshake_in_progress[client_key] = True

                # STEP 2: Reply SYN-ACK immediately
                # Build TCP packet for SYN-ACK
                next_ack = pkt_seq + 1
                syn_ack_packet = build_tcp_packet(send_ip, client_ip, listen_port, client_port,
                                                  seq=server_seq, ack_seq=next_ack, syn=1, ack=1)
                ip_header = build_ip_header(send_ip, client_ip, socket.IPPROTO_TCP, len(syn_ack_packet))
                full_packet = ip_header + syn_ack_packet

                # Send SYN-ACK packet
                print(f"[Streap_raw] accept: Sending SYN-ACK to {client_ip}:{client_port} from {send_ip}:{listen_port}")
                print(f"[Streap_raw] accept: SYN-ACK packet size: {len(full_packet)} bytes (IP={len(ip_header)}, TCP={len(syn_ack_packet)})")
                bytes_sent = s.sendto(full_packet, (client_ip, 0))
                print(f"Handshake2: Sent SYN-ACK to Client (Seq={server_seq}, Ack={next_ack}, bytes_sent={bytes_sent})")

                # Register connection to the associated queue for each connection associated 
                # with tupple client_key=(client_ip, client_port)
                with connections_lock:
                    connections[client_key] = conn_struct(
                        client_ip=client_ip,
                        client_port=client_port,
                        server_ip=send_ip,  # Use actual sending IP
                        server_port=listen_port,
                        state="SYN_RCVD",
                        server_seq=server_seq,
                        client_seq=pkt_seq, 
                        expected_final_ack=server_seq + 1,
                        last_activity=time.time(),
                        window_size=outer_pkt_window
                    )
                    session = connections[client_key]

                # STEP 3: Wait for client FIN-ACK (Final ack)
                # The final ACK will arrive on the per-connection queue, not the SYN queue
                deadline = time.time() + 10.0
                while time.time() < deadline:
                    try:
                        packet, addr = q.get(timeout=0.5)
                        print(f"[Streap_raw] accept: Got packet from per-connection queue for {client_ip}:{client_port}")
                    except queue.Empty:
                        print(f"[Streap_raw] accept: Per-connection queue empty for {client_ip}:{client_port}, waiting...")
                        continue

                    # Extract IP Header Length
                    ihl = (packet[0] & 0x0F) * 4
                    tcp_packet = packet[ihl:]
                    
                    if len(tcp_packet) < 20:
                        continue

                    # Unpack the received TCP header
                    tcph = struct.unpack('!HHLLBBHHH', tcp_packet[:20])
                    src_port, dest_port, pkt_seq, pkt_ack, flags, pkt_window = (
                        tcph[0],
                        tcph[1],
                        tcph[2],
                        tcph[3],
                        tcph[5],
                        tcph[6],
                    )

                    syn_flag = (flags & 0x02) >> 1
                    ack_flag = (flags & 0x10) >> 4
                    rst_flag = (flags & 0x04) >> 2
                    fin_flag = (flags & 0x01)
                    print(f"[Streap_raw] accept: Received packet in handshake wait - SYN={syn_flag}, ACK={ack_flag}, Seq={pkt_seq}, Ack={pkt_ack}")

                    # Check if this is the final ACK (ACK only, no SYN)
                    if rst_flag == 1:
                        print(f"[Streap_raw] accept: Received RST from {client_ip}:{client_port}, aborting handshake")
                        break
                    if syn_flag == 0 and ack_flag == 1 and rst_flag == 0 and fin_flag == 0 and pkt_ack == session.expected_final_ack:
                        print(f"[Streap_raw] accept: handshake3 Received FIN-ACK from Client (Seq={pkt_seq}, Ack={pkt_ack})")

                        with connections_lock:
                            if session.state != "SYN_RCVD":
                                print(f"[Streap_raw] accept: Non handshake state for {client_ip}:{client_port}")
                                break

                            # Update connection to ESTABLISHED
                            connections[client_key] = conn_struct(
                                client_ip=client_ip,
                                client_port=client_port,
                                server_ip=send_ip,
                                server_port=listen_port,
                                state="ESTABLISHED",
                                server_seq=pkt_ack,
                                client_seq=pkt_seq,
                                expected_final_ack=session.expected_final_ack,
                                last_activity=time.time(),
                                window_size=pkt_window,
            
                            )
                            session = connections[client_key]

                        # Clear handshake in progress flag
                        with handshake_lock:
                            handshake_in_progress[client_key] = False

                        print(f"[Streap_raw] Etablished handshak with connection: ({client_ip}:{client_port}) ESTABLISHED")
                        
                        # Return the established connection info
                        return session
                
                # Fallback of the handshake timeout
                print(f"[Streap_raw] Handshake timeout for {client_ip}:{client_port}")
                with handshake_lock:
                    handshake_in_progress[client_key] = False
                remove_packet_queue(client_key)
                with connections_lock:
                    connections.pop(client_key, None)
                continue

            # STEP 3 Exception handling: Capture FIN ACK on SYN queue ---
            if session.state == "SYN_RCVD" and syn_flag == 0 and ack_flag == 1 and rst_flag == 0 and fin_flag == 0 and pkt_ack == session.expected_final_ack:
                print(f"[Streap_raw] accept: handshake3 received Final ACK from Client on SYN queue (Seq={pkt_seq}, Ack={pkt_ack})")
                print(f"[Streap_raw] accept: Fallback - got final ACK on SYN queue for {client_ip}:{client_port}")

                with connections_lock:
                    if session.state != "SYN_RCVD":
                        print(f"[Streap_raw] accept: Non handshake state for {client_ip}:{client_port}")
                        continue

                    # Update connection to ESTABLISHED
                    connections[client_key] = conn_struct(
                        client_ip=client_ip,
                        client_port=client_port,
                        server_ip=send_ip,
                        server_port=listen_port,
                        state="ESTABLISHED",
                        server_seq=pkt_ack,
                        client_seq=pkt_seq,
                        expected_final_ack=session.expected_final_ack,
                        last_activity=time.time(),
                        window_size=outer_pkt_window,
                    )
                    session = connections[client_key]

                # Clear handshake in progress flag
                with handshake_lock:
                    handshake_in_progress[client_key] = False

                print(f"[Streap_raw] Etablished handshak with connection: ({client_ip}:{client_port}) ESTABLISHED")
                
                # Return the established connection info
                return session

    except KeyboardInterrupt:
        print("\n[-] Server stopped.")
        # Clear handshake flags on interrupt
        with handshake_lock:
            handshake_in_progress.clear()
        raise

recv_buffers={}

def run_conn_recv(s: socket.socket, conn_info: conn_struct, idle_timeout: float = 30.0) -> bytes:
    """
    Receive data on an established connection using raw sockets.
    This function handles incoming packets for a specific connection by reading
    from the packet dispatcher's per-connection queue.
    
    Args:
        s: raw socket
        conn_info: conn_struct tuple for the connection
    
    Returns:
        bytes: The received data payload, or empty bytes if connection closed
    """
    client_ip = conn_info.client_ip
    client_port = conn_info.client_port
    client_key = (client_ip, client_port)
    listen_ip = conn_info.server_ip
    listen_port = conn_info.server_port
    
    # Get the packet queue for this connection from the dispatcher
    packet_queue = get_packet_queue(client_key)
    last_recv_time = time.time()
    
    print(f"[Streap_raw] run_conn_recv: Starting receive loop for {client_ip}:{client_port} (waiting for data...)")
    
    try:
        while True:
            # Get packet from the dispatcher queue instead of reading directly from socket
            try:
                packet, addr = packet_queue.get(timeout=1.0)
            except queue.Empty:
                with connections_lock:
                    if client_key not in connections:
                        return b""
                if time.time() - last_recv_time >= idle_timeout:
                    print(f"[Streap_raw] run_conn_recv: Idle timeout ({idle_timeout}s) for {client_ip}:{client_port}")
                    return b""
                continue

            # Extract IP Header Length
            ihl = (packet[0] & 0x0F) * 4
            tcp_packet = packet[ihl:]
            
            if len(tcp_packet) < 20:
                continue

            # Unpack the received TCP header
            tcph = struct.unpack('!HHLLBBHHH', tcp_packet[:20])
            src_port, dest_port, pkt_seq, pkt_ack, flags, = (
                tcph[0],
                tcph[1],
                tcph[2],
                tcph[3],
                tcph[5],
                
            )

            # Bypass non-listen port
            if dest_port != listen_port:
                continue

            # Check if this packet is for our connection
            if src_port != client_port:
                continue

            last_recv_time = time.time()
            
            syn_flag = (flags & 0x02) >> 1
            ack_flag = (flags & 0x10) >> 4
            psh_flag = (flags & 0x08) >> 3
            fin_flag = (flags & 0x01)
            rst_flag = (flags & 0x04) >> 2

            print(f"[Streap_raw] run_conn_recv: Received packet from {client_ip}:{client_port} (SYN={syn_flag}, ACK={ack_flag}, PSH={psh_flag}, FIN={fin_flag}, RST={rst_flag}, Seq={pkt_seq}, Ack={pkt_ack})")

            with connections_lock:
                if client_key not in connections:
                    return b""
                session = connections[client_key]
                recv_buffers.setdefault(client_key, {'in_order': bytearray(), 'out_of_order': {}})
                
            # Handle FIN (connection close -> CLOSE_WAIT, de close_connection gui FIN thu 2)
            if fin_flag:
                print(f"[Streap_raw] Received FIN from {client_ip}:{client_port}")
                next_ack = pkt_seq + 1
                ack_packet = build_tcp_packet(listen_ip, client_ip, listen_port, client_port,
                                              seq=session.server_seq, ack_seq=next_ack, ack=1)
                ip_header = build_ip_header(listen_ip, client_ip, socket.IPPROTO_TCP, len(ack_packet))
                s.sendto(ip_header + ack_packet, (client_ip, 0))

                with connections_lock:
                    if client_key in connections:
                        connections[client_key] = session._replace(
                            state="CLOSE_WAIT",
                            client_seq=next_ack,
                            last_activity=time.time()
                        )
                return b""

            # Handle RST (connection reset)
            if rst_flag:
                print(f"[Streap_raw] Received RST from {client_ip}:{client_port}")
                with connections_lock:
                    if client_key in connections:
                        del connections[client_key]
                        recv_buffers.pop(client_key, None)
                # Clean up packet queue
                remove_packet_queue(client_key)
                return b""

            # Update last activity
            with connections_lock:
                if client_key in connections:
                    connections[client_key] = session._replace(last_activity=time.time())

            # Handle data payload (PSH + ACK) or (ACK with data) - Fast path ACK
            # Some clients may not set PSH flag for small requests
            has_data = len(tcp_packet) > ((tcp_packet[12] >> 4) & 0x0F) * 4
            
            if (psh_flag and ack_flag) or (ack_flag and has_data and not syn_flag and not fin_flag and not rst_flag):
                # Dynamically look up header length to bypass any incoming TCP Options
                tcp_header_len = ((tcp_packet[12] >> 4) & 0x0F) * 4
                app_payload = tcp_packet[tcp_header_len:]

                if len(app_payload) > 0:
                    print(f"[Streap_raw] Received {len(app_payload)} bytes of data from {client_ip}:{client_port}")
                    print(f"[Streap_raw] Received payload: {app_payload[:100]}...")
                    data_return = b""
                    with connections_lock:
                        if client_key not in connections:
                            return b""
                        session = connections[client_key]
                        recv_buffers.setdefault(client_key, {'in_order': bytearray(), 'out_of_order': {}})
                        expected_seq = session.client_seq
                        
                        if pkt_seq == expected_seq: #in_order
                            recv_buffers[client_key]['in_order'] += app_payload
                            next_ack = pkt_seq + len(app_payload)
                            while next_ack in recv_buffers[client_key]['out_of_order']:
                                payload = recv_buffers[client_key]['out_of_order'].pop(next_ack)
                                recv_buffers[client_key]['in_order'] += payload
                                next_ack += len(payload)
                                
                            data_return = bytes(recv_buffers[client_key]['in_order'])
                            recv_buffers[client_key]['in_order'].clear()
                            used_buffer = sum(len(v) for v in recv_buffers[client_key]['out_of_order'].values())
                            rwnd = max(0, min(DEFAULT_TCP_WINDOW_BYTES, MAX_RECV_BUFFER_BYTES - used_buffer))
                            
                        elif pkt_seq > expected_seq: #out_of_order
                            used_buffer = len(recv_buffers[client_key]['in_order']) + sum(len(v) for v in recv_buffers[client_key]['out_of_order'].values())
                    
                            if used_buffer + len(app_payload) <= MAX_RECV_BUFFER_BYTES:
                                recv_buffers[client_key]['out_of_order'][pkt_seq] = app_payload
                                used_buffer += len(app_payload)
                            rwnd = max(0, min(DEFAULT_TCP_WINDOW_BYTES, MAX_RECV_BUFFER_BYTES - used_buffer))
                            next_ack = expected_seq

                        # Send ACK for received data IMMEDIATELY (fast path)
                        # next_ack = pkt_seq + len(app_payload)
                        else:
                            used_buffer = len(recv_buffers[client_key]['in_order']) + sum(len(v) for v in recv_buffers[client_key]['out_of_order'].values())
                            rwnd = max(0, min(DEFAULT_TCP_WINDOW_BYTES, MAX_RECV_BUFFER_BYTES - used_buffer))
                            next_ack = expected_seq
                        
                        # Update sequence numbers AFTER ACK sent
                        connections[client_key] = session._replace(
                            server_seq=session.server_seq,
                            client_seq=next_ack,
                            last_activity=time.time()
                            )
                        
                    ack_packet = build_tcp_packet(session.server_ip, client_ip, listen_port, client_port,
                                                seq=session.server_seq, ack_seq=next_ack, ack=1, window = rwnd)
                    ip_header = build_ip_header(session.server_ip, client_ip, socket.IPPROTO_TCP, len(ack_packet))
                    s.sendto(ip_header + ack_packet, (client_ip, 0))
                    print(f"[Streap_raw] Sent ACK for data (Ack={next_ack})")

                    # Return the received payload
                    if not data_return:
                        continue
                    return data_return

            # Handle pure ACK (no data)
            elif ack_flag and not syn_flag and not psh_flag and not has_data:
                print(f"[Streap_raw] Received ACK from {client_ip}:{client_port} (Ack={pkt_ack})")
                with connections_lock:
                    if client_key in connections:
                        connections[client_key] = session._replace(
                            server_seq=pkt_ack,
                            last_activity=time.time()
                        )

    except KeyboardInterrupt:
        print("\n[Streap_raw] Receive loop interrupted.")
        return b""
    except Exception as e:
        print(f"[Streap_raw] Error in run_conn_recv: {e}")
        return b""


def run_conn_send(s: socket.socket, conn_info: conn_struct, payload: bytes) -> int:
    """
    Send data on an established connection using raw sockets.
    
    Args:
        s: Raw socket
        conn_info: conn_struct tuple for the connection
        payload: Bytes payload to send
    
    Returns:
        int: Number of bytes sent, or -1 on error
    """
    client_ip = conn_info.client_ip
    client_port = conn_info.client_port
    client_key = (client_ip, client_port)
    listen_ip = conn_info.server_ip
    listen_port = conn_info.server_port
    
    with connections_lock:
        if client_key not in connections:
            print(f"[Streap_raw] run_conn_send Connection not found for {client_ip}:{client_port}")
            return -1
        session = connections[client_key]
    offset = 0
    payload_len = len(payload)
    initial_seq = session.server_seq
    target = initial_seq + payload_len 
    send_base = session.server_seq 
    next_seq = session.server_seq
    dup_ack_count = 0
    cwnd = float(INITIAL_CWND_SEGMENTS * MSS) # featue 3
   
    rwnd = session.window_size  # Client Receive window 
    packet_queue = get_packet_queue(client_key)

    unacked_segments= {}
    
    cubic_origin = 0.0    # gốc đường cong CUBIC cố định trong 1 epoch 
    timer_start = None     
    rtt_sample_seq = None   # 1 segment mẫu mỗi chu kỳ RTT
    rtt_sample_end = None
    rtt_sample_time = 0.0

#  - feature 2: probe timer - 
    probe_timer_armed = False
    probe_pto = INITIAL_SEC
    next_probe_deadline = 0.0
    probe_count = 0
# --
# ^ feature 3 ^ 
    ssthresh = DEFAULT_TCP_WINDOW_BYTES
    cc_state = CongestionState.SLOW_START
    w_max = 0.0
    epoch_start = None
    cubic_k = 0.0
    estimated_rtt = None
    dev_rtt = None
    timeout_interval = INITIAL_SEC
# ---
    try:
        while send_base < target:
            with connections_lock:
                if client_key not in connections:
                    print(f"[Streap_raw] run_conn_send Connection lost for {client_ip}:{client_port}")
                    return -1
                curr_session = connections[client_key]
            
            while next_seq < target:
                in_flight = next_seq - send_base
                #feature 3 (sửa) cai cwnd phải ép về int để thỏa cái chunk_size phải là int
                effective_window = min(int(cwnd), rwnd)
                remaining_window = effective_window - in_flight
                if remaining_window <= 0:
                    break
                chunk_size = min(remaining_window, payload_len - offset, MSS)
                chunk = payload[offset:offset + chunk_size]
                with connections_lock:
                    local_rwnd = get_local_rwnd(recv_buffer=recv_buffers, client_key=client_key)
                bytes_sent = send_tcp_data_segment(
                    s, listen_ip, client_ip, listen_port, client_port,
                    seq=next_seq, ack_seq=curr_session.client_seq, payload=chunk, window = local_rwnd
                )
        
                print(f"[Streap_raw] run_conn_send Sent {bytes_sent} bytes to {client_ip}:{client_port}")
                offset += bytes_sent
                now_send = time.time()
                unacked_segments[next_seq] = [chunk, now_send, False]
                
                if timer_start is None:
                    timer_start = now_send
                if rtt_sample_seq is None and cc_state != CongestionState.FAST_RECOVERY:
                    rtt_sample_seq = next_seq
                    rtt_sample_end = next_seq + bytes_sent
                    rtt_sample_time = now_send

                # Update sequence numbers
                next_seq += bytes_sent
                with connections_lock:
                    if client_key in connections:
                        connections[client_key] = curr_session._replace(
                            server_seq=next_seq,
                            last_activity=now_send
                        )
            processed_packets = []

            #feature 2: arm probe timer when blocked
            #check if sender is blocked due to rwnd = 0 or expected_window = 0
            if rwnd == 0 and send_base < target:
                if not probe_timer_armed:
                    probe_timer_armed = True
                    rtt_deadlock = estimated_rtt if (estimated_rtt is not None and estimated_rtt > 0) else INITIAL_SEC
                    probe_pto = calculate_pto(rtt=rtt_deadlock)
                    next_probe_deadline = time.time() + probe_pto
                    probe_count = 0
                    print(f"[Streap_raw] run_conn_send: Sender blocked, arming probe timer (PTO={probe_pto:.3f}s)")

            #wake up on time for probe deadline so it dont oversleep and miss the deadline
            if probe_timer_armed:
                time_to_deadline = max(0.005, next_probe_deadline - time.time())
                current_timeout = min(timeout_interval, time_to_deadline)
            elif (timer_start is not None) and (send_base in unacked_segments):
                current_timeout = max(0.005, (timer_start + timeout_interval) - time.time())
            else:
                current_timeout = timeout_interval
            try:
                #feature 3 (sửa)
                packet, addr = packet_queue.get(timeout=current_timeout)
                processed_packets.append((packet, addr))
                while True:
                    processed_packets.append(packet_queue.get_nowait())
            except queue.Empty:
                pass
            for packet, addr in processed_packets: 
                # Extract IP Header Length
                ihl = (packet[0] & 0x0F) * 4
                tcp_packet = packet[ihl:]
                
                if len(tcp_packet) < 20:
                    continue

                # Unpack the received TCP header
                tcph = struct.unpack('!HHLLBBHHH', tcp_packet[:20])
                src_port, dest_port, pkt_seq, pkt_ack, flags, pkt_window = (
                    tcph[0],
                    tcph[1],
                    tcph[2],
                    tcph[3],
                    tcph[5],
                    tcph[6]
                )

                # Bypass non-listen port
                if dest_port != listen_port:
                    continue

                # Check if this packet is for our connection
                if src_port != client_port:
                    continue
                
                syn_flag = (flags & 0x02) >> 1
                ack_flag = (flags & 0x10) >> 4
                psh_flag = (flags & 0x08) >> 3
                fin_flag = (flags & 0x01)
                rst_flag = (flags & 0x04) >> 2
                print(f"[Streap_raw] run_conn_recv: Received packet from {client_ip}:{client_port} (SYN={syn_flag}, ACK={ack_flag}, RST={rst_flag}, Seq={pkt_seq}, Ack={pkt_ack})")

                with connections_lock:
                    if client_key not in connections:
                        return -1
                    session = connections[client_key]
                    curr_session = session

                
                # Handle RST (connection reset)
                if fin_flag: 
                    print(f"[Streap_raw] Received FIN from {client_ip}:{client_port}")
                    # Send ACK for FIN
                    next_ack = pkt_seq + 1
                    ack_packet = build_tcp_packet(listen_ip, client_ip, listen_port, client_port,
                                                seq=session.server_seq, ack_seq=next_ack, ack=1)
                    ip_header = build_ip_header(listen_ip, client_ip, socket.IPPROTO_TCP, len(ack_packet))
                    s.sendto(ip_header + ack_packet, (client_ip, 0))
                                    
                    with connections_lock:
                        if client_key in connections:
                            connections[client_key] = session._replace(
                                    state="CLOSE_WAIT",
                                    client_seq=next_ack,
                                    last_activity=time.time()
                                )
                    return -1

                if rst_flag:
                    print(f"[Streap_raw] Received RST from {client_ip}:{client_port}")
                    with connections_lock:
                        connections.pop(client_key, None)
                        recv_buffers.pop(client_key, None)
                    remove_packet_queue(client_key)
                    return -1

                # Update last activity
                with connections_lock:
                    if client_key in connections:
                        connections[client_key] = session._replace(last_activity=time.time())

                # Handle data payload (PSH + ACK) or (ACK with data) - Fast path ACK
                # Some clients may not set PSH flag for small requests
                has_data = len(tcp_packet) > ((tcp_packet[12] >> 4) & 0x0F) * 4
                if (psh_flag and ack_flag) or (ack_flag and has_data and not syn_flag and not fin_flag and not rst_flag):
                    # # Dynamically look up header length to bypass any incoming TCP Options
                    # tcp_header_len = ((tcp_packet[12] >> 4) & 0x0F) * 4
                    # app_payload = tcp_packet[tcp_header_len:]
                    
                    # if len(app_payload) > 0:
                    #     print(f"[Streap_raw] Received {len(app_payload)} bytes of data from {client_ip}:{client_port}")
                    #     print(f"[Streap_raw] Received payload: {app_payload[:100]}...")
                        
                    #     # Send ACK for received data IMMEDIATELY (fast path)
                    #     next_ack = pkt_seq + len(app_payload)
                        
                    #     ack_packet = build_tcp_packet(session.server_ip, client_ip, listen_port, client_port,
                    #                                 seq=session.server_seq, ack_seq=next_ack, ack=1)
                    #     ip_header = build_ip_header(session.server_ip, client_ip, socket.IPPROTO_TCP, len(ack_packet))
                    #     s.sendto(ip_header + ack_packet, (client_ip, 0))
                    #     print(f"[Streap_raw] Sent ACK for data (Ack={next_ack})")
                        
                    #     # Update sequence numbers AFTER ACK sent
                    #     with connections_lock:
                    #         if client_key in connections:
                    #             connections[client_key] = session._replace(
                    #                 server_seq=session.server_seq,
                    #                 client_seq=next_ack,
                    #                 last_activity=time.time()
                    #             )
                            
                    #     # Return the received payload
                    #     return app_payload
                    if pkt_ack > send_base or (pkt_ack == send_base and pkt_window >= rwnd):
                        rwnd = pkt_window
                        if rwnd > 0 and probe_timer_armed:
                            probe_timer_armed = False
                            print(f"[Streap_raw] run_conn_send: Received ACK with rwnd > 0, disarming probe timer")
                        if (pkt_ack > send_base):
                            # ^ feature 3 (thêm) ^
                            now = time.time()
                            acked_bytes = pkt_ack - send_base
                            if rtt_sample_seq is not None and pkt_ack >= rtt_sample_end:
                                has_retrans = any (seg[2] for seq, seg in unacked_segments.items()
                                    if seq + len(seg[0]) <= pkt_ack)
                                if not has_retrans:
                                    sample_rtt = max(0.001, now - rtt_sample_time)
                                    estimated_rtt, dev_rtt, timeout_interval = update_timeout_interval(estimated_rtt, dev_rtt, sample_rtt)
                                rtt_sample_seq = None
                                rtt_sample_end = None
                            # ----
                            send_base = pkt_ack
                            if next_seq < send_base:
                                offset += (send_base - next_seq)
                                next_seq = send_base
                            dup_ack_count = 0
                            for acked_seq in list(unacked_segments.keys()):
                                if acked_seq + len(unacked_segments[acked_seq][0]) <= pkt_ack:
                                    del unacked_segments[acked_seq]
                            timer_start = now if unacked_segments else None
                            
                            # ^ Feature 3 (thêm) ^
                            if cc_state == CongestionState.FAST_RECOVERY:
                                cwnd = float(ssthresh)
                                epoch_start = None
                                cc_state = CongestionState.CONGESTION_AVOIDANCE
                            elif cc_state == CongestionState.SLOW_START:
                                cwnd += float(acked_bytes)
                                if cwnd >= ssthresh:
                                    cc_state = CongestionState.CONGESTION_AVOIDANCE
                                    epoch_start = None
                            elif cc_state == CongestionState.CONGESTION_AVOIDANCE:
                                target_cwnd, epoch_start, cubic_k, cubic_origin = compute_cubic_target(
                                    cwnd, w_max, epoch_start, cubic_k, cubic_origin, now, MSS
                                )
                                if target_cwnd > cwnd:
                                    cwnd += ((target_cwnd - cwnd) / cwnd) * acked_bytes

                        with connections_lock:
                            if client_key in connections:
                                connections[client_key] = connections[client_key]._replace(
                                    window_size=rwnd,
                                    last_activity=time.time()
                                )
                    # packet_queue.put((packet, addr))  # Put back the packet for run_conn_recv to handle
                    continue

                # Handle pure ACK (no data)
                if ack_flag and not syn_flag and not has_data:
                    print(f"[Streap_raw] Received ACK from {client_ip}:{client_port} (Ack={pkt_ack})")
                    
                    if pkt_ack > send_base:
                        rwnd = pkt_window
                        if rwnd > 0 and probe_timer_armed:
                            probe_timer_armed = False
                            print(f"[Streap_raw] run_conn_send: Received ACK with rwnd > 0, disarming probe timer")
                        with connections_lock:
                            if client_key in connections:
                                connections[client_key] = connections[client_key]._replace(
                                    window_size=rwnd,
                                    last_activity=time.time()
                                )
                        # ^ Feature 3 (thêm) ^
                        now = time.time()
                        acked_bytes = pkt_ack - send_base
                        if (pkt_ack > send_base):
                            # ^ feature 3 (thêm) ^
                            now = time.time()
                            acked_bytes = pkt_ack - send_base
                            if rtt_sample_seq is not None and pkt_ack >= rtt_sample_end:
                                has_retrans = any (seg[2] for seq, seg in unacked_segments.items()
                                    if seq + len(seg[0]) <= pkt_ack)
                                if not has_retrans:
                                    sample_rtt = max(0.001, now - rtt_sample_time)
                                    estimated_rtt, dev_rtt, timeout_interval = update_timeout_interval(estimated_rtt, dev_rtt, sample_rtt)
                                rtt_sample_seq = None
                                rtt_sample_end = None
                        # ----
                        send_base = pkt_ack
                        if next_seq < send_base:
                            offset += (send_base - next_seq)
                            next_seq = send_base
                        dup_ack_count = 0
                        for acked_seq in list(unacked_segments.keys()):
                            # ^feature 3 (sửa)^
                            if acked_seq + len(unacked_segments[acked_seq][0]) <= pkt_ack:
                                del unacked_segments[acked_seq]
                        timer_start = now if unacked_segments else None
                        #  ^Feature 3^
                        if cc_state == CongestionState.FAST_RECOVERY:
                            cwnd = float(ssthresh)
                            epoch_start = None
                            cc_state = CongestionState.CONGESTION_AVOIDANCE
                        elif cc_state == CongestionState.SLOW_START:
                            cwnd += float(acked_bytes)
                            if cwnd >= ssthresh:
                                cc_state = CongestionState.CONGESTION_AVOIDANCE
                                epoch_start = None
                        elif cc_state == CongestionState.CONGESTION_AVOIDANCE:
                            target_cwnd, epoch_start, cubic_k, cubic_origin = compute_cubic_target(
                                cwnd, w_max, epoch_start, cubic_k, cubic_origin, now, MSS
                            )
                            if target_cwnd > cwnd:
                                cwnd += ((target_cwnd - cwnd) / cwnd) * acked_bytes
                        # ---
                    
                    elif pkt_ack == send_base:
                        old_rwnd = rwnd
                        rwnd = pkt_window
                        if rwnd > 0 and probe_timer_armed:
                            probe_timer_armed = False
                            print(f"[Streap_raw] run_conn_send: Received ACK with rwnd > 0, disarming probe timer")
                        with connections_lock:
                            if client_key in connections:
                                connections[client_key] = connections[client_key]._replace(
                                    window_size=rwnd,
                                    last_activity=time.time()
                                )
                        if pkt_window == old_rwnd and rwnd > 0:      
                            dup_ack_count += 1
                            if dup_ack_count == 3 and send_base in unacked_segments:
                              # ^ Feature 3 ^
                                w_max = cwnd
                                ssthresh = max(int(cwnd * CUBIC_BETA), 2 * MSS)
                                cwnd = float(ssthresh + 3 * MSS)
                                epoch_start = None
                                cc_state = CongestionState.FAST_RECOVERY
                            # ----
                            #Retransmit
                                seg = unacked_segments[send_base]
                                with connections_lock:
                                    local_rwnd = get_local_rwnd(recv_buffer=recv_buffers, client_key=client_key)
                                
                                send_tcp_data_segment(s, listen_ip, client_ip, listen_port, client_port,
                                                      seq=send_base, ack_seq=curr_session.client_seq, payload=seg[0], window = local_rwnd)
                                seg[1] = time.time()
                                timer_start = seg[1]
                                seg[2] = True
                                if rtt_sample_seq is not None and send_base <= rtt_sample_seq:
                                    rtt_sample_seq = None
                                    rtt_sample_end = None
                            elif dup_ack_count > 3 and cc_state == CongestionState.FAST_RECOVERY:
                                cwnd += float(MSS)
                          # ====================
                              
                    # with connections_lock:
                    #     if client_key in connections:
                    #         connections[client_key] = session._replace(
                    #             server_seq=pkt_ack,
                    #             last_activity=time.time()
                    #         )
                
            
            if (not probe_timer_armed) and (timer_start is not None) and (send_base in unacked_segments):
                oldest_seg = unacked_segments[send_base]

                if time.time() - timer_start >= timeout_interval:
                    w_max = cwnd
                    ssthresh = max(int(cwnd * CUBIC_BETA), 2 * MSS)
                    cwnd = float(MSS)
                    epoch_start = None
                    cc_state = CongestionState.SLOW_START
                    dup_ack_count = 0

                    oldest_seg[2] = True
                    if rtt_sample_seq is not None and send_base <= rtt_sample_seq:
                        rtt_sample_seq = None
                        rtt_sample_end = None

                    with connections_lock:
                        local_rwnd = get_local_rwnd(recv_buffer=recv_buffers, client_key=client_key)
                    send_tcp_data_segment(
                        s, listen_ip, client_ip, listen_port, client_port,
                        seq=send_base, ack_seq=curr_session.client_seq, payload=oldest_seg[0], window=local_rwnd
                    )
                    oldest_seg[1] = time.time()
                    timer_start = oldest_seg[1]
                    timeout_interval = min(timeout_interval * 2, MAX_SEC)
                    print(f"[Streap_raw] run_conn_send: Retransmitted segment at Seq={send_base} due to timeout")
   
            # ^ feature 2: zero-window probe ^
            if probe_timer_armed and time.time() >= next_probe_deadline:
                probe_count += 1
                idx = send_base - initial_seq
                probe_payload = payload[idx:idx + 1] if 0 <= idx < payload_len else b"\x00"
                probe_seq = send_base
                print (f"[Streap_raw] run_conn_send: Probe timer expired, sending zero-window probe packet (count={probe_count}, seq={probe_seq}, PTO={probe_pto:.3f}s)")
                with connections_lock:
                    local_rwnd = get_local_rwnd(recv_buffer=recv_buffers, client_key=client_key)
                send_tcp_data_segment(
                    s, listen_ip, client_ip, listen_port, client_port,
                    seq=probe_seq, ack_seq=curr_session.client_seq, payload=probe_payload, window = local_rwnd
                )

                # double PTO for next attempt (capped at MAX_SEC = 60s)
                probe_pto = min(probe_pto * 2.0, MAX_SEC)
                next_probe_deadline = time.time() + probe_pto
                print(f"[Streap_raw] run_conn_send: Next probe deadline in (PTO={probe_pto:.3f}s)")


        return payload_len
        
    except Exception as e:
        print(f"[Streap_raw] run_conn_send Error in run_conn_send: {e}")
        return -1


def close_connection(s: socket.socket, conn_info: conn_struct, wait_timeout: float = INITIAL_SEC):
    # Close TCP connection (Passive CLOSE_WAIT/LAST_ACK & Active FIN_WAIT_1/2).
    client_ip = conn_info.client_ip
    client_port = conn_info.client_port
    client_key = (client_ip, client_port)
    listen_ip = conn_info.server_ip
    listen_port = conn_info.server_port

    # Kiểm tra kết nối còn tồn tại không (nếu đã bị RST xóa từ trước thì thoát êm, không gửi FIN)
    with connections_lock:
        session = connections.get(client_key)
        if session is None:
            recv_buffers.pop(client_key, None)
        else:
            local_rwnd = get_local_rwnd(recv_buffers, client_key)

    if session is None:
        remove_packet_queue(client_key)
        return

    packet_queue = get_packet_queue(client_key)

    try:
        # 1. ESTABLISHED, đọc queue check peer đã gửi FIN hoặc RST
        peer_rst = False
        if session.state == "ESTABLISHED":
            while True:
                try:
                    packet, _ = packet_queue.get_nowait()
                except queue.Empty:
                    break

                ihl = (packet[0] & 0x0F) * 4
                tcp_packet = packet[ihl:]
                if len(tcp_packet) < 20:
                    continue
                tcph = struct.unpack('!HHLLBBHHH', tcp_packet[:20])
                if tcph[1] != listen_port or tcph[0] != client_port:
                    continue
                if tcph[5] & 0x04:  # RST -> hủy luôn, không gửi FIN
                    peer_rst = True
                    break
                if tcph[5] & 0x01:  # Peer đã gửi FIN -> sang CLOSE_WAIT, client_seq = pkt_seq + 1
                    with connections_lock:
                        if client_key in connections:
                            session = connections[client_key]._replace(
                                state="CLOSE_WAIT",
                                client_seq=tcph[2] + 1,
                                last_activity=time.time()
                            )
                            connections[client_key] = session

        if peer_rst:
            return

        # 2. Gửi FIN+ACK
        my_fin_seq = session.server_seq
        expected_fin_ack = my_fin_seq + 1
        closing_state = "LAST_ACK" if session.state == "CLOSE_WAIT" else "FIN_WAIT_1"

        with connections_lock:
            if client_key in connections:
                session = connections[client_key]._replace(
                    state=closing_state,
                    server_seq=expected_fin_ack,
                    last_activity=time.time()
                )
                connections[client_key] = session

        fin_packet = build_tcp_packet(
            listen_ip, client_ip, listen_port, client_port,
            seq=my_fin_seq, ack_seq=session.client_seq, ack=1, fin=1, window=local_rwnd
        )
        ip_header = build_ip_header(listen_ip, client_ip, socket.IPPROTO_TCP, len(fin_packet))
        s.sendto(ip_header + fin_packet, (client_ip, 0))
        print(f"[Streap_raw] close_connection ({closing_state}): Sent FIN+ACK (Seq={my_fin_seq}, Ack={session.client_seq})")

        # 3. Chờ gói cuối (tối đa wait_timeout = 1s)
        deadline = time.time() + wait_timeout
        while time.time() < deadline:
            try:
                packet, _ = packet_queue.get(timeout=0.05)
            except queue.Empty:
                continue

            ihl = (packet[0] & 0x0F) * 4
            tcp_packet = packet[ihl:]
            if len(tcp_packet) < 20:
                continue
            tcph = struct.unpack('!HHLLBBHHH', tcp_packet[:20])
            if tcph[1] != listen_port or tcph[0] != client_port:
                continue
            pkt_seq, pkt_ack, flags = tcph[2], tcph[3], tcph[5]

            if flags & 0x04:  # RST
                break

            if closing_state == "LAST_ACK":
                # Passive close: nhận ACK cho FIN của mình -> CLOSED
                if (flags & 0x10) and pkt_ack == expected_fin_ack:
                    break
            else:
                # Active close:
                # Nếu nhận pure ACK cho FIN của mình -> FIN_WAIT_1 -> FIN_WAIT_2
                if (flags & 0x10) and pkt_ack == expected_fin_ack and not (flags & 0x01):
                    with connections_lock:
                        if client_key in connections:
                            connections[client_key] = connections[client_key]._replace(
                                state="FIN_WAIT_2",
                                last_activity=time.time()
                            )
                # Nhận FIN từ peer (sau ACK hoặc nhận FIN+ACK) -> gửi final ACK -> CLOSED
                if flags & 0x01:
                    final_ack = build_tcp_packet(
                        listen_ip, client_ip, listen_port, client_port,
                        seq=expected_fin_ack, ack_seq=pkt_seq + 1, ack=1, window=local_rwnd
                    )
                    ip_header = build_ip_header(listen_ip, client_ip, socket.IPPROTO_TCP, len(final_ack))
                    s.sendto(ip_header + final_ack, (client_ip, 0))
                    print(f"[Streap_raw] close_connection (Active): Sent final ACK (Seq={expected_fin_ack}, Ack={pkt_seq + 1})")
                    break

    finally:
        # 4. Giải phóng 3 bảng
        with connections_lock:
            connections.pop(client_key, None)
            recv_buffers.pop(client_key, None)
        remove_packet_queue(client_key)

def close_all_connections():
    """Close all connections and clean up."""
    with connections_lock:
        connections.clear()
        

def get_local_rwnd(recv_buffer, client_key) -> int:
    """Remaining free space in the local receive buffer."""
    recv_buffer.setdefault(client_key, {'in_order': bytearray(), 'out_of_order': {}})
    out_of_order_bytes = sum(len(chunk) for chunk in recv_buffer[client_key]['out_of_order'].values())
    used_bytes = len(recv_buffer[client_key]['in_order']) + out_of_order_bytes
    free_bytes = MAX_RECV_BUFFER_BYTES - used_bytes
    local_rwnd = max(0, free_bytes)
    return min(local_rwnd, DEFAULT_TCP_WINDOW_BYTES)

def update_timeout_interval(estimated_rtt, dev_rtt, sample_rtt):
    if estimated_rtt is None:
        estimated_rtt = sample_rtt
        dev_rtt = sample_rtt / 2.0
    else:
        dev_rtt = (1.0 - RTT_EWMA_BETA) * dev_rtt + RTT_EWMA_BETA * abs(estimated_rtt - sample_rtt)
        estimated_rtt = (1.0 - RTT_EWMA_ALPHA) * estimated_rtt + RTT_EWMA_ALPHA * sample_rtt
    timeout_interval = min(MAX_SEC, estimated_rtt + 4.0 * dev_rtt)
    timeout_interval = max(MIN_SEC, timeout_interval)
    return estimated_rtt, dev_rtt, timeout_interval
  
# Feature 3 helper function cho phase 2 va tham do
def compute_cubic_target(
    cwnd: float,
    w_max: float,
    epoch_start,
    cubic_k: float,
    origin_point: float,
    now: float,
    mss: int,
):
    mss_f = float(mss)

#dieu kien check coi cai nay la ack1 hay ack2,3,4,...
    if epoch_start is None:
        epoch_start = now
        # dieu kien cua phase 2
        if cwnd < w_max:
            cubic_k = (max(0.0, (w_max - cwnd) / mss_f) /CUBIC_C ) ** (1.0 / 3.0)
            origin_point = w_max
        # khi tham do
        else:
            cubic_k = 0.0
            origin_point = cwnd
            
    t = max(0.0, now - epoch_start)
    w_cubic_seg = CUBIC_C*((t -cubic_k) ** 3) + (origin_point / mss_f)
    w_cubic_bytes = w_cubic_seg * mss_f

    return w_cubic_bytes, epoch_start, cubic_k, origin_point