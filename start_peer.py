import argparse
from start_backend import setup_rst_block
from apps.peer import create_peer

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Start StreapRous P2P Chat Peer")
    parser.add_argument("--server-ip", default=None, help="Advertised IP of this Peer VM")
    parser.add_argument("--port", type=int, required=True, help="Port của Peer (vd: 9001)")
    parser.add_argument("--tracker-ip", required=True, help="IP Bridged của Tracker server")
    parser.add_argument("--tracker-port", type=int, default=8000, help="Port của Tracker server")
    args = parser.parse_args()

    setup_rst_block("0.0.0.0", args.port)
    create_peer(
        server_ip= args.server_ip,
        port=args.port,
        tracker_ip=args.tracker_ip,
        tracker_port=args.tracker_port,
    )
