import json
import queue
import random
import socket
import struct
import threading
import time
import secrets
import signal
from daemon import StreapRous
from daemon.backend import create_backend
# ======================== SECURITY ========================
from daemon.security import (
    ENCRYPTED_HEADER,
    InvalidToken,
    decrypt_payload,
    encrypt_payload,
)
# ==========================================================

from streaprous_socket.streaprous_packet_dispatcher import (
    get_packet_queue,
    remove_packet_queue,
)
from daemon.httpadapter import _recv_full_http_raw
from streaprous_socket.streaprous_raw_connection import (
    build_ip_header,
    build_tcp_packet,
    clean_expired_connections,
    close_connection,
    conn_struct,
    connections,
    connections_lock,
    create_raw_socket,
    get_interface_ip,
    run_conn_recv,
    run_conn_send,
)

app = StreapRous()
lock = threading.Lock()
net_lock = threading.Lock()
_target_locks = {}
_target_locks_guard = threading.Lock()

PEER_STATE = {
    "username": "",
    "logged_in": False,
    "advertised_ip": "0.0.0.0",
    "port": 8001,
    "tracker_ip": "0.0.0.0",
    "tracker_port": 9000,
    "cookie": ""
}
FILE_STORE = {}       # {file_id: {"name": str, "type": str, "size": int, "data": str}}
active_peers = {}     # {username: {"username": str, "ip": str, "port": int}}
connected_peers = {}  # {username: {"ip": str, "port": int}}
channel_messages = {} # {channel_name: [msg_obj, ...]}
unread_counts = {}    # {channel_name: int}
channel_members = {}  # {channel_name: [username, ...]}


def _get_target_lock(dst_ip: str, dst_port: int) -> threading.Lock:
    key = (dst_ip, int(dst_port))
    with _target_locks_guard:
        if key not in _target_locks:
            _target_locks[key] = threading.Lock()
        return _target_locks[key]


def _store_file_and_get_meta(file_obj) -> dict | None:
    if not isinstance(file_obj, dict) or not file_obj.get("data"):
        return None
    file_id = str(file_obj.get("file_id") or secrets.token_hex(8))
    meta = {
        "file_id": file_id,
        "name": str(file_obj.get("name") or "file.bin"),
        "type": str(file_obj.get("type") or "application/octet-stream"),
        "size": int(file_obj.get("size") or 0),
    }
    with lock:
        FILE_STORE[file_id] = {**meta, "data": file_obj["data"]}
    return meta


@app.route("/get-file", methods=["POST"])
def get_file(headers="guest", body="anonymous"):
    data = parse_body(body)
    file_id = str(data.get("file_id") or "").strip()
    if not file_id:
        return 400, _json_bytes({"error": "Missing file_id"})
    with lock:
        item = FILE_STORE.get(file_id)
    if not item:
        return 404, _json_bytes({"error": "File not found"})
    return _json_bytes(item)


def raw_connect(
    sock,
    local_ip: str,
    local_port: int,
    remote_ip: str,
    remote_port: int,
    timeout: float = 8.0,
    syn_retry_interval: float = 0.4,
):
    remote_key = (remote_ip, remote_port)
    q = get_packet_queue(remote_key)

    # Drain any stale packets left in queue from a previous connection
    while True:
        try:
            q.get_nowait()
        except queue.Empty:
            break

    local_seq = random.randint(1000, 0xFFFF)
    syn_pkt = build_tcp_packet(
        local_ip, remote_ip, local_port, remote_port, seq=local_seq, ack_seq=0, syn=1
    )
    syn_frame = (
        build_ip_header(local_ip, remote_ip, socket.IPPROTO_TCP, len(syn_pkt)) + syn_pkt
    )
    try:
        sock.sendto(syn_frame, (remote_ip, 0))
    except OSError as e:
        print(f"[Peer] raw_connect: Failed to send SYN to {remote_ip}:{remote_port}: {e}")
        remove_packet_queue(remote_key)
        return None
    last_syn_sent = time.time()

    deadline = time.time() + timeout
    remote_seq = None
    remote_win = 65535
    while time.time() < deadline:
        now = time.time()
        if now - last_syn_sent >= syn_retry_interval:
            try:
                sock.sendto(syn_frame, (remote_ip, 0))
            except OSError as e:
                print(f"[Peer] raw_connect: Failed to retry SYN to {remote_ip}:{remote_port}: {e}")
                remove_packet_queue(remote_key)
                return None
            last_syn_sent = now

        wait_time = min(0.2, max(0.05, deadline - now))
        try:
            pkt, _ = q.get(timeout=wait_time)
        except queue.Empty:
            continue

        if len(pkt) < 20:
            continue
        ihl = (pkt[0] & 0x0F) * 4
        if len(pkt) < ihl + 20:
            continue
        tcph = struct.unpack("!HHLLBBHHH", pkt[ihl:ihl + 20])
        flags = tcph[5]
        if (
            tcph[0] == remote_port
            and tcph[1] == local_port
            and (flags & 0x12) == 0x12
            and tcph[3] == local_seq + 1
        ):
            remote_seq = tcph[2]
            remote_win = tcph[6]
            break

    if remote_seq is None:
        remove_packet_queue(remote_key)
        return None

    local_seq += 1
    remote_next_seq = remote_seq + 1
    ack_pkt = build_tcp_packet(
        local_ip, remote_ip, local_port, remote_port, seq=local_seq, ack_seq=remote_next_seq, ack=1
    )
    try:
        sock.sendto(
            build_ip_header(local_ip, remote_ip, socket.IPPROTO_TCP, len(ack_pkt)) + ack_pkt,
            (remote_ip, 0),
        )
    except OSError as e:
        print(f"[Peer] raw_connect: Failed to send final ACK to {remote_ip}:{remote_port}: {e}")
        remove_packet_queue(remote_key)
        return None

    session = conn_struct(
        client_ip=remote_ip,
        client_port=remote_port,
        server_ip=local_ip,
        server_port=local_port,
        state="ESTABLISHED",
        server_seq=local_seq,
        client_seq=remote_next_seq,
        expected_final_ack=0,
        last_activity=time.time(),
        window_size=remote_win,
    )
    with connections_lock:
        connections[remote_key] = session
    return session


def raw_http_request(
    dst_ip: str,
    dst_port: int,
    method: str,
    path: str,
    payload: str = None,
    src_ip: str = None,
    timeout: float = 8.0,
    cookie: str = "",
):
    local_ip = src_ip if (src_ip and src_ip != "0.0.0.0") else get_interface_ip()
    local_port = int(PEER_STATE["port"])

    body_bytes = payload.encode("utf-8") if isinstance(payload, str) else (payload or b"")
    req_lines = [
        f"{method.upper()} {path} HTTP/1.1",
        f"Host: {dst_ip}:{dst_port}",
        "Connection: close",
        # ======================== SECURITY ========================
        f"{ENCRYPTED_HEADER}: 1",
        # ==========================================================
    ]
    if cookie:
        req_lines.append(f"Cookie: {cookie}")
    if body_bytes:
        # ======================== SECURITY ========================
        body_bytes = encrypt_payload(body_bytes)
        req_lines.append("Content-Type: text/plain")
        req_lines.append(f"Content-Length: {len(body_bytes)}")
    http_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8") + body_bytes

    target_lock = _get_target_lock(dst_ip, dst_port)
    with target_lock:
        sock = None
        conn_info = None
        try:
            sock = create_raw_socket()
            conn_info = raw_connect(
                sock, local_ip, local_port, dst_ip, dst_port, timeout=timeout
            )
            if conn_info is None:
                return 0, {}, '{"error": "TCP handshake timeout"}'

            sent = run_conn_send(sock, conn_info, http_bytes)
            if sent < 0:
                return 0, {}, '{"error": "Connection broken or send timeout"}'
            raw_resp = _recv_full_http_raw(sock, conn_info)
        except (socket.timeout, TimeoutError):
            return 0, {}, '{"error": "Socket timeout"}'
        except (BrokenPipeError, ConnectionResetError, OSError) as e:
            return 0, {}, json.dumps({"error": f"Network error: {e}"})
        finally:
            if conn_info is not None:
                try:
                    close_connection(sock, conn_info)
                except Exception as e:
                    print(f"[Peer] close_connection error: {e}")
            if sock is not None:
                sock.close()

    if not raw_resp or b"\r\n\r\n" not in raw_resp:
        return 0, {}, ""
    head_bytes, resp_body = raw_resp.split(b"\r\n\r\n", 1)
    header_lines = head_bytes.decode("utf-8", errors="ignore").splitlines()
    first_line = header_lines[0] if header_lines else ""
    try:
        status_code = int(first_line.split()[1]) if len(first_line.split()) >= 2 else 200
    except ValueError:
        status_code = 502

    resp_headers = {}
    for line in header_lines[1:]:
        if ":" in line:
            hk, hv = line.split(":", 1)
            resp_headers[hk.strip().lower()] = hv.strip()
    # ======================== SECURITY ========================
    if resp_headers.get(ENCRYPTED_HEADER.lower()) == "1" and resp_body:
        try:
            resp_body = decrypt_payload(resp_body)
        except (InvalidToken, ValueError) as exc:
            print(
                f"[Peer] Failed to decrypt response from "
                f"{dst_ip}:{dst_port}: {type(exc).__name__}"
            )
            return 0, resp_headers, '{"error": "Failed to decrypt response"}'
    # ==========================================================

    return status_code, resp_headers, resp_body.decode("utf-8", errors="replace")


def _json_bytes(payload: dict) -> bytes:
    return json.dumps(payload).encode("utf-8")


def parse_body(body) -> dict:
    if isinstance(body, dict):
        return body
    if not body or body in ("anonymous", "guest"):
        return {}
    try:
        return json.loads(body)
    except (TypeError, json.JSONDecodeError):
        return {}


def _is_failed(res: dict) -> bool:
    code = res.get("_http_status", 200)
    return code == 0 or code >= 400 or ("error" in res and len(res) <= 2)


def _http_call(target_ip: str, target_port: int, method: str, path: str, payload: dict = None, timeout: float = 8.0) -> dict:
    body_str = json.dumps(payload) if payload is not None else None

    is_tracker = (
        target_ip == PEER_STATE["tracker_ip"]
        and int(target_port) == int(PEER_STATE["tracker_port"])
    )
    with lock:
        send_cookie = PEER_STATE["cookie"] if is_tracker else ""
    status, resp_headers, resp_body = raw_http_request(
        target_ip,
        int(target_port),
        method,
        path,
        payload=body_str,
        src_ip=PEER_STATE["advertised_ip"],
        cookie=send_cookie,
        timeout=timeout,
    )
    if is_tracker:
        if "set-cookie" in resp_headers:
            cookie_pair = resp_headers["set-cookie"].split(";", 1)[0].strip()
            with lock:
                PEER_STATE["cookie"] = cookie_pair
        elif status == 401 and not path.startswith("/login"):
            with lock:
                PEER_STATE["cookie"] = ""
                PEER_STATE["logged_in"] = False
                PEER_STATE["username"] = ""
            print("[Peer] Tracker session expired (401). Reset logged_in state.")

    if not resp_body:
        return {"_http_status": status or 502, "error": f"No response from {target_ip}:{target_port}"}
    try:
        data = json.loads(resp_body)
        if isinstance(data, dict):
            data["_http_status"] = status
            return data
        return {"_http_status": status, "data": data}
    except json.JSONDecodeError:
        return {"_http_status": status, "raw": resp_body}


def _send_p2p_async(target_ip: str, target_port: int, path: str, payload: dict):
    def _worker():
        try:
            res = _http_call(target_ip, target_port, "POST", path, payload)
            if _is_failed(res):
                print(f"[Peer:{PEER_STATE['username'] or 'guest'}] Delivery failed to {target_ip}:{target_port}: {res.get('error')}")
        except Exception as exc:
            print(f"[Peer:{PEER_STATE['username'] or 'guest'}] P2P send error to {target_ip}:{target_port}: {exc}")

    threading.Thread(target=_worker, daemon=True).start()


def _sync_peer_list() -> dict:
    res = _http_call(PEER_STATE["tracker_ip"], PEER_STATE["tracker_port"], "GET", "/get-list")
    if _is_failed(res):
        return res
    peers_list = res.get("peers", []) if isinstance(res, dict) else []
    channels_map = res.get("channels", {}) if isinstance(res, dict) else {}
    with lock:
        active_peers.clear()
        for p in peers_list:
            uname = p.get("username")
            if uname:
                active_peers[uname] = {"username": uname, "ip": p["ip"], "port": int(p["port"])}
        channel_members.clear()
        for ch, members in channels_map.items():
            channel_members[ch] = list(members)
    return {"peers": list(active_peers.values()), "channels": res.get("channels", {})}

HEARTBEAT_INTERVAL = 40  # < PEER_TTL (120s)
def _heartbeat_loop():
    """Dinh ky goi /get-list de Tracker cap nhat last_seen va UI co danh sach peer moi."""
    while True:
        time.sleep(HEARTBEAT_INTERVAL)
        if not PEER_STATE.get("logged_in"):
            continue
        try:
            res = _sync_peer_list()
            if _is_failed(res):
                print(f"[Peer:{PEER_STATE['username']}] Heartbeat failed: {res.get('error')}")
        except Exception as e:
            print(f"[Peer] Heartbeat error: {e}")


# client - server

@app.route("/login", methods=["POST"])
@app.route("/login/", methods=["POST"])
def login(headers="guest", body="anonymous"):
    data = parse_body(body)
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    if not username:
        return 400, _json_bytes({"error": "Missing username"})
    if not password:
        return 400, _json_bytes({"error": "Missing password"})
    r1 = _http_call(
        PEER_STATE["tracker_ip"], PEER_STATE["tracker_port"],
        "POST", "/login", {"username": username, "password": password},
    )
    if _is_failed(r1):
        code = r1.get("_http_status") or 401
        return code, _json_bytes({"error": r1.get("error", "Tracker login failed")})

    r2 = _http_call(
        PEER_STATE["tracker_ip"], PEER_STATE["tracker_port"],
        "POST", "/submit-info",
        {
            "username": username,
            "ip": PEER_STATE["advertised_ip"],
            "port": PEER_STATE["port"],
        },
    )
    if _is_failed(r2):
        code = r2.get("_http_status") or 400
        return code, _json_bytes({"error": r2.get("error", "Submit info failed")})

    with lock:
        PEER_STATE["username"] = username
        PEER_STATE["logged_in"] = True

    _sync_peer_list()
    print(f"[Peer:{username}] Registered at {PEER_STATE['advertised_ip']}:{PEER_STATE['port']}")
    return _json_bytes({"username": username})

@app.route("/logout", methods=["POST"])
@app.route("/logout/", methods=["POST"])
def logout(headers="guest", body="anonymous"):
    if PEER_STATE.get("logged_in"):
        res = _http_call(PEER_STATE["tracker_ip"], PEER_STATE["tracker_port"], "POST", "/logout", {}, timeout=5.0)
        if _is_failed(res):
            print(f"[Peer] Tracker logout failed (will expire by TTL): {res.get('error')}")
    with lock:
        PEER_STATE["cookie"] = ""
        PEER_STATE["logged_in"] = False
        PEER_STATE["username"] = ""
        connected_peers.clear()
    return _json_bytes({"status": "logged_out"})

@app.route("/peers", methods=["GET"])
@app.route("/get-list", methods=["GET"])
@app.route("/get-list/", methods=["GET"])
def discover_peers(headers="guest", body="anonymous"):
    try:
        res = _sync_peer_list()
        if _is_failed(res):
            code = res.get("_http_status") or 502
            return code, _json_bytes({"error": res.get("error", "Failed to fetch peers")})
        return _json_bytes(res)
    except Exception as exc:
        return 500, _json_bytes({"error": str(exc)})


@app.route("/add-list", methods=["POST"])
@app.route("/add-list/", methods=["POST"])
@app.route("/create-channel", methods=["POST"])
def create_or_join_channel(headers="guest", body="anonymous"):
    if not PEER_STATE["logged_in"]:
        return 401, _json_bytes({"error": "Login first"})
    data = parse_body(body)
    channel = str(data.get("channel", "")).strip()
    username = str(data.get("username") or PEER_STATE["username"]).strip()

    if not username:
        return 401, _json_bytes({"error": "Login first"})
    if not channel:
        return 400, _json_bytes({"error": "Missing channel name"})

    res = _http_call(
        PEER_STATE["tracker_ip"], PEER_STATE["tracker_port"],
        "POST", "/add-list", {"username": username, "channel": channel},
    )
    if _is_failed(res):
        code = res.get("_http_status") or 401
        return code, _json_bytes({"error": res.get("error", "Session expired, please login again")})
    with lock:
        channel_messages.setdefault(channel, [])
        unread_counts.setdefault(channel, 0)

    return _json_bytes({"channel": channel})


# p2p

@app.route("/connect-peer", methods=["POST"])
@app.route("/connect-peer/", methods=["POST"])
def connect_peer(headers="guest", body="anonymous"):
    data = parse_body(body)
    target_user = str(data.get("username", "")).strip()
    target_ip = str(data.get("ip", "")).strip()
    target_port = data.get("port")

    if target_user and (not target_ip or target_port is None):
        with lock:
            cached = active_peers.get(target_user)
        if cached:
            target_ip = cached["ip"]
            target_port = cached["port"]

    if not target_user or not target_ip or target_port is None:
        return 400, _json_bytes({"error": "Missing username, ip, or port"})
    if target_user == PEER_STATE["username"]:
        return 400, _json_bytes({"error": "Cannot connect to self"})

    with lock:
        connected_peers[target_user] = {"ip": target_ip, "port": int(target_port)}

    if not data.get("is_callback", False):
        if not PEER_STATE["logged_in"]:
            return 401, _json_bytes({"error": "Login first"})
        _send_p2p_async(target_ip, int(target_port), "/connect-peer", {
            "username": PEER_STATE["username"],
            "ip": PEER_STATE["advertised_ip"],
            "port": PEER_STATE["port"],
            "is_callback": True,
        })

    print(f"[Peer:{PEER_STATE['username']}] Connected P2P with {target_user} ({target_ip}:{target_port})")
    return _json_bytes({"peer": target_user})


@app.route("/send-peer", methods=["POST"])
@app.route("/send-peer/", methods=["POST"])
def send_peer(headers="guest", body="anonymous"):
    data = parse_body(body)
    channel = str(data.get("channel") or "").strip()
    content = str(data.get("content") or data.get("message") or "").strip()
    file_obj = data.get("file")
    if not content and not file_obj:
        return 400, _json_bytes({"error": "Empty content or file"})

    file_meta = _store_file_and_get_meta(file_obj)

    if data.get("incoming", False):
        sender = str(data.get("sender", "unknown"))
        if channel.startswith("dm:") or not channel or channel == "None":
            channel = f"dm:{sender}"
        msg_obj = {
            "sender": sender,
            "channel": channel,
            "content": content,
            "timestamp": data.get("timestamp", time.strftime("%H:%M:%S")),
            "file": file_meta,
        }
        with lock:
            channel_messages.setdefault(channel, []).append(msg_obj)
            unread_counts[channel] = unread_counts.get(channel, 0) + 1
        return _json_bytes({"message": msg_obj})

    if not PEER_STATE["logged_in"]:
        return 401, _json_bytes({"error": "Login first"})

    target_user = str(data.get("target_user") or data.get("to") or "").strip()
    if not channel or channel == "None":
        channel = f"dm:{target_user}"
    with lock:
        target = connected_peers.get(target_user)
        if not target:
            return 404, _json_bytes({"error": f"Peer '{target_user}' not connected"})
        msg_obj = {
            "sender": PEER_STATE["username"],
            "channel": channel,
            "content": content,
            "file": file_meta,
            "timestamp": time.strftime("%H:%M:%S"),
        }
        channel_messages.setdefault(channel, []).append(msg_obj)

    p2p_file = {**file_meta, "data": file_obj["data"]} if file_meta else None
    _send_p2p_async(target["ip"], target["port"], "/send-peer", {**msg_obj, "file": p2p_file, "incoming": True})
    return _json_bytes({"to": target_user, "message": msg_obj})


@app.route("/broadcast-peer", methods=["POST"])
@app.route("/broadcast-peer/", methods=["POST"])
def broadcast_peer(headers="guest", body="anonymous"):
    if not PEER_STATE["logged_in"]:
        return 401, _json_bytes({"error": "Login first"})

    data = parse_body(body)
    channel = str(data.get("channel") or "").strip()
    if not channel:
        return 400, _json_bytes({"error": "Select or join a channel first"})
    content = str(data.get("content") or data.get("message") or "").strip()
    file_obj = data.get("file")
    if not content and not file_obj:
        return 400, _json_bytes({"error": "Empty content or file"})

    sync_res = _sync_peer_list()
    if _is_failed(sync_res):
        code = sync_res.get("_http_status") or 401
        return code, _json_bytes({"error": sync_res.get("error", "Session expired, please login again")})

    file_meta = _store_file_and_get_meta(file_obj)
    with lock:
        msg_obj = {
            "sender": PEER_STATE["username"],
            "channel": channel,
            "content": content,
            "file": file_meta,
            "timestamp": time.strftime("%H:%M:%S"),
        }
        channel_messages.setdefault(channel, []).append(msg_obj)
        member_list = channel_members.get(channel, [])
        targets = [
            (uname, connected_peers[uname])
            for uname in member_list
            if uname != PEER_STATE["username"] and uname in connected_peers
        ]

    p2p_file = {**file_meta, "data": file_obj["data"]} if file_meta else None
    sent_names = []
    for uname, target in targets:
        sent_names.append(uname)
        _send_p2p_async(target["ip"], target["port"], "/send-peer", {**msg_obj, "file": p2p_file, "incoming": True})

    return _json_bytes({"sent_to": sent_names, "message": msg_obj})


# ---------------------------------------------------------------------------
# 5. Các Route phục vụ Web UI cục bộ
# ---------------------------------------------------------------------------

@app.route("/ui/state", methods=["GET"])
@app.route("/state", methods=["GET"])
def ui_state(headers="guest", body="anonymous"):
    with lock:
        snapshot = {
            "username": PEER_STATE["username"],
            "logged_in": PEER_STATE["logged_in"],
            "address": f"{PEER_STATE['advertised_ip']}:{PEER_STATE['port']}",
            "active_peers": dict(active_peers),
            "connected_peers": dict(connected_peers),
            "channels": [k for k in channel_messages.keys() if not k.startswith("dm:")],
            "messages": {k: list(v) for k, v in channel_messages.items()},
            "unread": dict(unread_counts),
        }
    return _json_bytes(snapshot)


@app.route("/read", methods=["POST"])
def mark_read(headers="guest", body="anonymous"):
    data = parse_body(body)
    channel = str(data.get("channel", "")).strip()
    if channel:
        with lock:
            unread_counts[channel] = 0
    return _json_bytes({"channel": channel})


def create_peer(port: int, tracker_ip: str, tracker_port: int, interface: str = None, server_ip: str = None):
    advertised_ip = server_ip or get_interface_ip(interface)

    PEER_STATE.update({
        "username": "",
        "logged_in": False,
        "advertised_ip": advertised_ip,
        "port": int(port),
        "tracker_ip": tracker_ip,
        "tracker_port": int(tracker_port),
    })

    def _graceful_exit(signum, frame):
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        if PEER_STATE.get("logged_in"):
            print(f"\n[Peer:{PEER_STATE['username']}] Shutting down, notifying tracker...")
            try:
                _http_call(PEER_STATE["tracker_ip"], PEER_STATE["tracker_port"], "POST", "/logout", {}, timeout=3.0)
            except Exception as e:
                print(f"[Peer] Failed to notify tracker on exit: {e}")
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _graceful_exit)
    signal.signal(signal.SIGTERM, _graceful_exit)
    
    threading.Thread(target=clean_expired_connections, args=(60,), daemon=True).start()
    threading.Thread(target=_heartbeat_loop, daemon=True).start()

    print(f"[Peer:guest] Ready at http://{advertised_ip}:{port}/ ")
    create_backend("0.0.0.0", int(port), routes=app.routes)
