import json
import threading
import time
import secrets
from daemon import StreapRous
from daemon.backend import create_backend
from streaprous_socket.streaprous_raw_connection import clean_expired_connections

app = StreapRous()
state_lock = threading.Lock()
USERS = {"alice": "123", "bob": "123", "charlie": "123"}
SESSIONS = {}
SESSION_TIME = 500
PEER_TTL = 120
active_peers = {}
channels = {
    # "general": set()
}

def _extract_sid(headers):
    if not isinstance(headers, dict):
        return None
    cookie_header = ""
    for k, v in headers.items():
        if k.lower() == "cookie":
            cookie_header = str(v)
            break
    if not cookie_header:
        return None
    for pair in cookie_header.split(";"):
        if "=" in pair:
            ck, cv = pair.strip().split("=", 1)
            if ck.strip() == "session_id":
                return cv.strip()
    return None


def _remove_peer_locked(username):
    active_peers.pop(username, None)
    for members in channels.values():
        members.discard(username)


def get_session_user(headers):
    sid = _extract_sid(headers)
    if not sid:
        return None
    with state_lock:
        sess = SESSIONS.get(sid)
        if not sess:
            return None
        if time.time() > sess["expires_at"]:
            _remove_peer_locked(sess["username"])
            SESSIONS.pop(sid, None)
            return None
        return sess["username"]


def cleanup_stale_peers(ttl=PEER_TTL):
    while True:
        time.sleep(15)
        try:
            now = time.time()
            with state_lock:
                # 1. Gỡ các peer quá hạn ttl không thấy heartbeat (/get-list, /add-list, /submit-info)
                stale = [
                    uname for uname, info in active_peers.items()
                    if now - info.get("last_seen", 0) > ttl
                ]
                for uname in stale:
                    print(f"[Tracker] Peer '{uname}' timed out ({ttl}s), removing.")
                    _remove_peer_locked(uname)

                # 2. Dọn luôn các session đã hết hạn (tránh rò rỉ RAM nếu client không gọi lại nữa)
                expired_sids = [sid for sid, sess in SESSIONS.items() if now > sess["expires_at"]]
                for sid in expired_sids:
                    sess = SESSIONS.pop(sid, None)
                    if sess:
                        _remove_peer_locked(sess["username"])
        except Exception as e:
            print(f"[Tracker] Error in cleanup_stale_peers: {e}")

def _json_bytes(payload: dict) -> bytes:
    return json.dumps(payload).encode("utf-8")


def parse_body(body) -> dict:
    if isinstance(body, dict):
        return body
    if not body or body == "anonymous":
        return {}
    try:
        return json.loads(body)
    except (TypeError, json.JSONDecodeError):
        return {}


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
    with state_lock:
        if username in USERS and USERS[username] != password:
            return 401, _json_bytes({"error": "Invalid password"})
        USERS.setdefault(username, password)
        sid = secrets.token_hex(16)
        SESSIONS[sid] = {
            "username": username,
            "expires_at": time.time() + SESSION_TIME,
        }
    cookie_val = f"session_id={sid}; Path=/; Max-Age={SESSION_TIME}; HttpOnly"
    print(f"[Tracker] Login success: {username}")
    return 200, {"Set-Cookie": cookie_val}, _json_bytes({"username": username})

@app.route("/logout", methods=["POST"])
@app.route("/logout/", methods=["POST"])
def logout(headers="guest", body="anonymous"):
    sid = _extract_sid(headers)
    with state_lock:
        sess = SESSIONS.pop(sid, None) if sid else None
        if sess:
            _remove_peer_locked(sess["username"])
            print(f"[Tracker] Logout: {sess['username']}")
    return _json_bytes({"status": "ok"})


@app.route("/submit-info", methods=["POST"])
@app.route("/submit-info/", methods=["POST"])
def submit_info(headers="guest", body="anonymous"):
    auth_user = get_session_user(headers)
    if not auth_user:
        return 401, _json_bytes({"error": "Unauthorized: Missing or invalid session cookie or Session expired"})
    data = parse_body(body)
    peer_ip = str(data.get("ip", "")).strip()
    peer_port = data.get("port")

    if not peer_ip or peer_port is None:
        return 400,_json_bytes({"error": "Missing ip or port"})
    try:
        peer_port = int(peer_port)
        if not (1 <= peer_port <= 65535):
            raise ValueError("port out of range")
    except (TypeError, ValueError):
        return 400, _json_bytes({"error": "Invalid port number"})

    with state_lock:
        active_peers[auth_user] ={"username": auth_user,"ip":peer_ip, "port":peer_port, "last_seen": time.time(),}

    print(f"[Tracker] Registered peer '{auth_user}' -> {peer_ip}:{peer_port}")
    return _json_bytes({"peer": active_peers[auth_user]})


@app.route("/add-list", methods=["POST"])
@app.route("/add-list/", methods=["POST"])
def add_list(headers="guest", body="anonymous"):
    auth_user = get_session_user(headers)
    if not auth_user:
        return 401, _json_bytes({"error": "Unauthorized: Invalid session cookie or Session expired"})
    data = parse_body(body)
    channel = str(data.get("channel", "")).strip()
    if not channel:
        return 400,_json_bytes({"error": "Channel name is required"})
    with state_lock:
        if auth_user in active_peers:
            active_peers[auth_user]["last_seen"] = time.time()
        members = channels.setdefault(channel, set())
        members.add(auth_user)
        member_list = sorted(members)

    return _json_bytes({"peers": member_list, "channels": channel})


@app.route("/get-list", methods=["GET"])
@app.route("/get-list/", methods=["GET"])
def get_list(headers="guest", body="anonymous"):
    auth_user = get_session_user(headers)
    if not auth_user:
        return 401, _json_bytes({"error": "Unauthorized: Session expired"})
    with state_lock:
        if auth_user in active_peers:
            active_peers[auth_user]["last_seen"] = time.time()
        snap_peers = [dict(p) for p in active_peers.values()]
        snap_channels = {ch: sorted(list(members)) for ch, members in channels.items()}
    return _json_bytes({"peers": snap_peers, "channels": snap_channels})


def create_tracker(ip: str, port: int):
    threading.Thread(target=clean_expired_connections, args=(60,), daemon=True).start()
    threading.Thread(target=cleanup_stale_peers, args=(PEER_TTL,), daemon=True).start()
    create_backend(ip, int(port), routes=app.routes)

    
