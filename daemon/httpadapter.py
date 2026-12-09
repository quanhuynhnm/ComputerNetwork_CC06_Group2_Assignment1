#
# Copyright (C) 2026 pdnguyen of HCMC University of Technology VNU-HCM.
# All rights reserved.
# This file is part of the CO3093/CO3094 course.
#
# StreapRous release
#
# The authors hereby grant to Licensee personal permission to use
# and modify the Licensed Source Code for the sole purpose of studying
# while attending the course
#

"""
daemon.httpadapter
~~~~~~~~~~~~~~~~~

This module provides a http adapter object to manage and persist 
http settings (headers, bodies). The adapter supports both
raw URL paths and RESTful route definitions, and integrates with
Request and Response objects to handle client-server communication.
"""

from .request import Request
from .response import Response
from .dictionary import CaseInsensitiveDict

from .security import (
    ENCRYPTED_HEADER,
    InvalidToken,
    decrypt_payload,
    encrypt_payload,
)
import asyncio
import inspect
import socket

# Import streaprous raw connection functions
from streaprous_socket.streaprous_raw_connection import (
    run_conn_recv,
    run_conn_send,
    close_connection
)
def _recv_full_http_raw(sock, conn_info) -> bytes:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = run_conn_recv(sock, conn_info)
        if not chunk:
            return bytes(buf)
        buf.extend(chunk)
    sep_idx = buf.index(b"\r\n\r\n")
    head = bytes(buf[:sep_idx])
    body = bytearray(buf[sep_idx + 4:])

    content_len = 0
    for line in head.decode("utf-8", errors="ignore").split("\r\n"):
        if line.lower().startswith("content-length:"):
            try:
                content_len = max(0, int(line.split(":", 1)[1].strip() or 0))
            except ValueError:
                content_len = 0
            break

    while len(body) < content_len:
        chunk = run_conn_recv(sock, conn_info)
        if not chunk:
            break
        body.extend(chunk)

    return head + b"\r\n\r\n" + bytes(body)
class HttpAdapter:
    """
    A mutable :class:`HTTP adapter <HTTP adapter>` for managing client connections
    and routing requests.

    The `HttpAdapter` class encapsulates the logic for receiving HTTP requests,
    dispatching them to appropriate route handlers, and constructing responses.
    It supports RESTful routing via hooks and integrates with :class:`Request <Request>` 
    and :class:`Response <Response>` objects for full request lifecycle management.

    Attributes:
        ip (str): IP address of the client.
        port (int): Port number of the client.
        conn (socket): Active socket connection.
        connaddr (tuple): Address of the connected client.
        routes (dict): Mapping of route paths to handler functions.
        request (Request): Request object for parsing incoming data.
        response (Response): Response object for building and sending replies.
        conn_info (conn_struct): streaprous connection info for raw socket.
        raw_socket (socket): Raw socket for streaprous communication.
    """

    __attrs__ = [
        "ip",
        "port",
        "conn",
        "connaddr",
        "routes",
        "request",
        "response",
        "conn_info",
        "raw_socket",
    ]

    def __init__(self, ip, port, conn, connaddr, routes):
        """
        Initialize a new HttpAdapter instance.

        :param ip (str): IP address of the client.
        :param port (int): Port number of the client.
        :param conn (socket): Active socket connection.
        :param connaddr (tuple): Address of the connected client.
        :param routes (dict): Mapping of route paths to handler functions.
        """

        #: IP address.
        self.ip = ip
        #: Port.
        self.port = port
        #: Connection
        self.conn = conn
        #: Conndection address
        self.connaddr = connaddr
        #: Routes
        self.routes = routes
        #: Request
        self.request = Request()
        #: Response
        self.response = Response()
        #: streaprous connection info
        self.conn_info = None
        #: raw socket for streaprous communication
        self.raw_socket = None

    def handle_client(self, conn, addr, routes):
        """
        Handle an incoming client connection.

        This method reads the request from the socket, prepares the request object,
        invokes the appropriate route handler if available, builds the response,
        and sends it back to the client.

        :param conn (socket): The client socket connection.
        :param addr (tuple): The client's address.
        :param routes (dict): The route mapping for dispatching requests.
        """

        # Connection handler.
        self.conn = conn
        # Connection address.
        self.connaddr = addr
        # Request handler
        req = self.request
        # Response handler
        resp = self.response

        print("[HttpAdapter] Invoke handle_client connection {}".format(addr))

        # Handle request hook
        response = b""
        try:
            # 1. Đặt timeout cho socket để tránh treo thread nếu client im lặng
            conn.settimeout(15.0)

            raw_data = conn.recv(4096)
            if not raw_data:
                print(f"[HttpAdapter] Client {addr} closed connection cleanly (EOF)")
                return

            msg = raw_data.decode("utf-8", errors="replace")
            req.prepare(msg, routes)

            if not req.method or not req.path:
                response = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Request"
            elif req.hook:
                content = req.hook(req.headers, req.body)
                if inspect.isawaitable(content):
                    content = asyncio.run(content)
                if isinstance(content, tuple):
                    content = content[-1]
                if isinstance(content, str):
                    content = content.encode("utf-8")
                resp._content = content
                resp.headers["Content-Type"] = "application/json"
                response = resp.build_response_header(req) + content
            else:
                # Build response
                response = resp.build_response(req)
            response = response if isinstance(response, bytes) else response.encode("utf-8")
            conn.sendall(response)
        except socket.timeout:
            print(f"[HttpAdapter] Socket timeout from {addr}")
        except (BrokenPipeError, ConnectionResetError) as e:
            print(f"[HttpAdapter] Client {addr} disconnected abruptly (Broken pipe / Reset): {e}")
        except OSError as e:
            print(f"[HttpAdapter] Socket OS error for {addr}: {e}")
        except Exception as e:
            print(f"[HttpAdapter] Error handling client {addr}: {e}")
            try:
                response = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 21\r\nConnection: close\r\n\r\nInternal Server Error"
                conn.sendall(response)
            except OSError:
                pass
        finally:
            # 5. Luôn đóng socket trong mọi trường hợp (tránh leak file descriptor)
            try:
                conn.close()
            except OSError:
                pass

    def handle_client_raw(self, raw_socket, conn_info, routes):
        """
        Handle an incoming client connection using streaprous raw connection.

        This method reads the request from the raw socket, prepares the request object,
        invokes the appropriate route handler if available, builds the response,
        and sends it back to the client using raw sockets.

        :param raw_socket (socket): The raw socket for communication.
        :param conn_info (conn_struct): The connection info for the client.
        :param routes (dict): The route mapping for dispatching requests.
        """
        # Request handler
        req = self.request
        # Response handler
        resp = self.response

        print("[HttpAdapter] Invoke handle_client_raw for {}:{}".format(conn_info.client_ip, conn_info.client_port))

        # Receive data using streaprous raw connection
        
        # data = run_conn_recv(raw_socket, conn_info)
        try:
            data = _recv_full_http_raw(raw_socket, conn_info)
            if not data:
                print("[HttpAdapter] No data received or connection closed")
                return

            # Tách header và body bằng bytes để không bị UnicodeDecodeError khi truyền binary/file
            if b"\r\n\r\n" in data:
                head_bytes, raw_body_bytes = data.split(b"\r\n\r\n", 1)
                msg = head_bytes.decode("utf-8", errors="ignore") + "\r\n\r\n" + raw_body_bytes.decode("utf-8", errors="replace")
            else:
                head_bytes, raw_body_bytes = data, b""
                msg = data.decode("utf-8", errors="replace")

            # Prepare request
            req.prepare(msg, routes)
            req.body_bytes = raw_body_bytes

            # ======================== SECURITY ========================
            # Decrypt incoming payload when Security Layer header is present
            is_encrypted = (
                (req.headers or {}).get(ENCRYPTED_HEADER.lower()) == "1"
            )
            decrypt_error = False
            if is_encrypted and req.body:
                try:
                    req.body = decrypt_payload(req.body).decode("utf-8")
                except (InvalidToken, ValueError) as exc:
                    print(
                        "[HttpAdapter] Decryption failed: {}".format(
                            type(exc).__name__
                        )
                    )
                    decrypt_error = True
            # ==========================================================

            # Handle request hook
            if not req.method or not req.path:
                response = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Request"
            # ======================== SECURITY ========================
            elif decrypt_error:
                content = (
                    b'{"error": "Decryption failed: '
                    b'invalid key or tampered payload"}'
                )
                resp._content = content
                resp.headers["Content-Type"] = "application/json"
                resp.headers["Access-Control-Allow-Origin"] = "*"
                header_bytes = resp.build_response_header(req).replace(
                    b"HTTP/1.1 200 OK",
                    b"HTTP/1.1 400 Bad Request",
                    1,
                )
                response = header_bytes + content
            # ==========================================================
            elif req.hook:
                content = req.hook(req.headers, req.body)
                if inspect.isawaitable(content):
                    content = asyncio.run(content)

                status_code = 200
                extra_headers = {}
                if isinstance(content, tuple):
                    if len(content) == 2:
                        status_code, content = content
                    elif len(content) == 3:
                        status_code, extra_headers, content = content

                if isinstance(content, str):
                    content = content.encode("utf-8")
                # ======================== SECURITY ========================
                if is_encrypted and content:
                    content = encrypt_payload(content)
                    resp.headers[ENCRYPTED_HEADER] = "1"
                    resp.headers["Content-Type"] = "text/plain"
                else:
                    resp.headers["Content-Type"] = "application/json"
                # ==========================================================
                resp._content = content
                resp.headers["Access-Control-Allow-Origin"] = "*"
                if isinstance(extra_headers, dict):
                    resp.headers.update(extra_headers)
                header_bytes = resp.build_response_header(req)
                if status_code != 200:
                    reason_map = {
                        400: "Bad Request",
                        401: "Unauthorized",
                        404: "Not Found",
                        500: "Internal Server Error",
                    }
                    reason = reason_map.get(status_code, "Error")
                    header_bytes = header_bytes.replace(
                        b"HTTP/1.1 200 OK",
                        f"HTTP/1.1 {status_code} {reason}".encode("utf-8"),
                        1,
                    )
                response = header_bytes + content
            # response = ""
            else:
                # Build response - returns bytes
                response = resp.build_response(req)
        
        # Send response using streaprous raw connection
            response = response if isinstance(response, bytes) else response.encode("utf-8")
            print(f"[HttpAdapter] HTTP Response ({len(response)} bytes): {response[:200]}")
            #
            # TODO run_conn_send packet
            # run_conn_send(..)
            sent = run_conn_send(raw_socket, conn_info, response)
            if sent < 0:
                print(f"[HttpAdapter] Send aborted/failed for {conn_info.client_ip}:{conn_info.client_port}")
        except (socket.timeout, TimeoutError) as e:
            print(f"[HttpAdapter] Socket timeout for {conn_info.client_ip}:{conn_info.client_port}: {e}")
        except (BrokenPipeError, ConnectionResetError, OSError) as e:
            print(f"[HttpAdapter] Connection broken/reset for {conn_info.client_ip}:{conn_info.client_port}: {e}")
        except Exception as e:
            print(f"[HttpAdapter] Error handling raw client: {e}")
            try:
                err_resp = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 21\r\nConnection: close\r\n\r\nInternal Server Error"
                run_conn_send(raw_socket, conn_info, err_resp)
            except Exception:
                pass
        finally:
            try:
                # Close connection with FIN packet
                #
                # TODO run_conn_send packet
                # close_connection(...)
                close_connection(raw_socket, conn_info)
            except Exception as e:
                print(f"[HttpAdapter] Error closing connection: {e}")

    async def handle_client_coroutine(self, reader, writer):
        """
        Handle an incoming client connection using stream reader writer asynchronously.

        This method reads the request from the socket, prepares the request object,
        invokes the appropriate route handler if available, builds the response,
        and sends it back to the client.

        :param conn (socket): The client socket connection.
        :param addr (tuple): The client's address.
        :param routes (dict): The route mapping for dispatching requests.
        """
        # Request handler
        req = self.request
        # Response handler
        resp = self.response

        print("[HttpAdapter] Invoke handle_client_coroutine connection {})".format(addr))
        addr = writer.get_extra_info("peername")

        # TODO Handle the request asynchronously
        msg = await reader.read(1024)


        req.prepare(msg.decode("utf-8"), routes={})

        # Handle request hook
        if req.hook:
            #
            # TODO: handle for App hook here
            #
            response = ""

        # Build response
        #print("[HttpAdapter] Start **ASYNC** build_response with type {}".format(type(req)))
        response = resp.build_response(req)

        # Send all the response asynchronously
        writer.write(response)
        await writer.drain()

    @property
    def extract_cookies(self, req, resp):
        """
        Build cookies from the :class:`Request <Request>` headers.

        :param req:(Request) The :class:`Request <Request>` object.
        :param resp: (Response) The res:class:`Response <Response>` object.
        :rtype: cookies - A dictionary of cookie key-value pairs.
        """
        cookies = {}
        for header in headers:
            if header.startswith("Cookie:"):
                cookie_str = header.split(":", 1)[1].strip()
                for pair in cookie_str.split(";"):
                    key, value = pair.strip().split("=")
                    cookies[key] = value
        return cookies

    def build_response(self, req, resp):
        """Builds a :class:`Response <Response>` object 

        :param req: The :class:`Request <Request>` used to generate the response.
        :param resp: The  response object.
        :rtype: Response
        """
        response = Response()

        # Set encoding.
        response.encoding = get_encoding_from_headers(response.headers)
        response.raw = resp
        response.reason = response.raw.reason

        if isinstance(req.url, bytes):
            response.url = req.url.decode("utf-8")
        else:
            response.url = req.url

        # Add new cookies from the server.
        response.cookies = extract_cookies(req)

        # Give the Response some context.
        response.request = req
        response.connection = self

        return response

    def build_json_response(self, req, resp):
        """Builds a :class:`Response <Response>` object from JSON data

        :param req: The :class:`Request <Request>` used to generate the response.
        :param resp: The  response object.
        :rtype: Response
        """
        response = Response(req)

        # Set encoding.
        response.raw = resp

        if isinstance(req.url, bytes):
            response.url = req.url.decode("utf-8")
        else:
            response.url = req.url

        # Give the Response some context.
        response.request = req
        response.connection = self

        return response


    # def get_connection(self, url, proxies=None):
        # """Returns a url connection for the given URL. 

        # :param url: The URL to connect to.
        # :param proxies: (optional) A Requests-style dictionary of proxies used on this request.
        # :rtype: int
        # """

        # proxy = select_proxy(url, proxies)

        # if proxy:
            # proxy = prepend_scheme_if_needed(proxy, "http")
            # proxy_url = parse_url(proxy)
            # if not proxy_url.host:
                # raise InvalidProxyURL(
                    # "Please check proxy URL. It is malformed "
                    # "and could be missing the host."
                # )
            # proxy_manager = self.proxy_manager_for(proxy)
            # conn = proxy_manager.connection_from_url(url)
        # else:
            # # Only scheme should be lower case
            # parsed = urlparse(url)
            # url = parsed.geturl()
            # conn = self.poolmanager.connection_from_url(url)

        # return conn


    def add_headers(self, request):
        """
        Add headers to the request.

        This method is intended to be overridden by subclasses to inject
        custom headers. It does nothing by default.

        
        :param request: :class:`Request <Request>` to add headers to.
        """
        pass

    def build_proxy_headers(self, proxy):
        """Returns a dictionary of the headers to add to any request sent
        through a proxy. 

        :class:`HttpAdapter <HttpAdapter>`.

        :param proxy: The url of the proxy being used for this request.
        :rtype: dict
        """
        headers = {}
        #
        # TODO: build your authentication here
        #       username, password =...
        # we provide dummy auth here
        #
        username, password = ("user1", "password")

        if username:
            headers["Proxy-Authorization"] = (username, password)

        return headers
    
