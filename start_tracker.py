import argparse
from start_backend import setup_rst_block
from apps.tracker import create_tracker

if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog='Backend', description='', epilog='Beckend daemon')
    parser.add_argument('--server-ip', default='0.0.0.0')
    parser.add_argument('--server-port', type=int, default=8000)
    args = parser.parse_args()

    setup_rst_block(args.server_ip, args.server_port)
    create_tracker(args.server_ip, args.server_port)