#!/usr/bin/env python3
"""Laboratorio local de portal cautivo y observación de red."""

from __future__ import annotations

import argparse
import datetime as dt
import http.server
import ipaddress
import json
import logging
import os
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import threading
import urllib.error
import urllib.request
from collections import deque
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent
EVENTS: deque[dict[str, Any]] = deque(maxlen=500)
EVENT_LOCK = threading.Lock()
LOGGER = logging.getLogger("captive-portal-lab")


def timestamp() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def log_event(kind: str, **fields: Any) -> dict[str, Any]:
    event = {"timestamp": timestamp(), "event": kind, **fields}
    with EVENT_LOCK:
        EVENTS.append(event)
    LOGGER.info(json.dumps(event, ensure_ascii=False, separators=(",", ":"), default=str))
    return event


def recent_events() -> list[dict[str, Any]]:
    with EVENT_LOCK:
        return list(EVENTS)


def configure_logging() -> None:
    (BASE_DIR / "logs").mkdir(exist_ok=True)
    name = dt.datetime.now().strftime("sesion_%Y%m%d_%H%M%S.log")
    LOGGER.setLevel(logging.INFO)
    LOGGER.propagate = False
    formatter = logging.Formatter("%(message)s")
    console = logging.StreamHandler()
    console.setFormatter(formatter)
    file_handler = logging.FileHandler(BASE_DIR / "logs" / name, encoding="utf-8")
    file_handler.setFormatter(formatter)
    LOGGER.handlers.clear()
    LOGGER.addHandler(console)
    LOGGER.addHandler(file_handler)


def validate_ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("--ip debe ser una dirección IPv4 o IPv6 válida") from exc
    if address.version != 4:
        raise argparse.ArgumentTypeError("--ip debe ser IPv4; las respuestas DNS A necesitan IPv4")
    if address.is_unspecified or address.is_multicast:
        raise argparse.ArgumentTypeError("--ip debe ser una IP LAN unicast concreta")
    return str(address)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Portal cautivo de laboratorio en red local")
    parser.add_argument("--ip", required=True, type=validate_ip, help="IP LAN de esta máquina")
    parser.add_argument("--dns-port", type=int, default=53)
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--https-port", type=int, default=443)
    parser.add_argument("--https", action="store_true", help="activa el servidor TLS")
    parser.add_argument("--no-dns", action="store_true")
    parser.add_argument("--no-http", action="store_true")
    parser.add_argument("--dry-run", action="store_true", help="valida y termina sin abrir puertos")
    parser.add_argument("--strict-tls", action="store_true", help="registra errores de handshake TLS")
    return parser


def validate_config(args: argparse.Namespace) -> None:
    for name in ("dns_port", "http_port", "https_port"):
        port = getattr(args, name)
        if not 1 <= port <= 65535:
            raise ValueError(f"--{name.replace('_', '-')} debe estar entre 1 y 65535")
    if args.ip is None:
        raise ValueError("--ip es obligatorio")
    if args.no_http and args.https and args.https_port == args.http_port:
        raise ValueError("HTTP y HTTPS no pueden compartir el mismo puerto")
    if not args.no_dns and args.dns_port == args.http_port and not args.no_http:
        # UDP y TCP pueden compartir un número de puerto sin conflicto.
        pass


def encode_name(name: str) -> bytes:
    labels = name.rstrip(".").split(".") if name.rstrip(".") else []
    return b"".join(bytes([len(label.encode("idna"))]) + label.encode("idna") for label in labels) + b"\x00"


def decode_question(packet: bytes) -> tuple[str, int, int] | None:
    if len(packet) < 17:
        return None
    offset = 12
    labels: list[str] = []
    while offset < len(packet):
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0 or offset + length > len(packet):
            return None
        labels.append(packet[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    if offset + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack_from("!HH", packet, offset)
    return ".".join(labels), qtype, qclass


def build_dns_response(packet: bytes, ip: str) -> tuple[bytes, str, int, str]:
    question = decode_question(packet)
    if question is None:
        raise ValueError("consulta DNS malformada")
    name, qtype, qclass = question
    if qclass != 1:
        answer_type = "unsupported-class"
        answer_data = b""
    elif qtype == 1:
        try:
            packed = ipaddress.IPv4Address(ip).packed
        except ipaddress.AddressValueError:
            packed = b""
        answer_type = "A"
        answer_data = struct.pack("!HHIH", 0xC00C, 1, 5, len(packed)) + packed if packed else b""
    elif qtype == 28:
        answer_type = "AAAA"
        answer_data = b""
    else:
        answer_type = "NOERROR-no-answer"
        answer_data = b""
    flags = 0x8000 | (packet[2] & 0x79) | (packet[3] & 0x10)  # respuesta, RD y opcode
    question_bytes = encode_name(name) + struct.pack("!HH", qtype, qclass)
    response = packet[:2] + struct.pack("!HHHHH", flags, 1, 1 if answer_data else 0, 0, 0) + question_bytes
    if answer_data:
        response += answer_data
    return response, name, qtype, answer_type


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        packet, sock = self.request
        try:
            response, name, qtype, answer = build_dns_response(packet, self.server.lab_ip)
            sock.sendto(response, self.client_address)
            log_event("dns", source_ip=self.client_address[0], name=name, type={1: "A", 28: "AAAA"}.get(qtype, str(qtype)), response=answer)
        except (ValueError, OSError) as exc:
            log_event("dns_error", source_ip=self.client_address[0], error=str(exc))


class ThreadedUDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


def _read_body(handler: http.server.BaseHTTPRequestHandler) -> bytes:
    try:
        length = min(max(int(handler.headers.get("Content-Length", "0")), 0), 2_000_000)
    except ValueError:
        length = 0
    return handler.rfile.read(length) if length else b""


class PortalHandler(http.server.BaseHTTPRequestHandler):
    server_version = "CaptivePortalLab/1.0"

    def _record(self, body: bytes = b"") -> None:
        log_event("http", client_ip=self.client_address[0], method=self.command, path=self.path,
                  query=urlsplit(self.path).query, headers=dict(self.headers.items()),
                  body=body.decode("utf-8", errors="replace"))

    def _send(self, status: int, body: bytes, content_type: str = "text/plain; charset=utf-8", headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:
        self._record()
        path = urlsplit(self.path).path
        if path in ("/hotspot-detect.html", "/library/test/success.html"):
            self._send(200, b"Portal de laboratorio disponible", headers={"Location": "/portal", "Refresh": "0; url=/portal"})
        elif path == "/portal":
            try:
                content = (BASE_DIR / "portal_page.html").read_bytes()
                self._send(200, content, "text/html; charset=utf-8")
            except OSError as exc:
                self._send(500, f"No se puede leer portal_page.html: {exc}".encode())
        elif path == "/log":
            payload = json.dumps(recent_events(), ensure_ascii=False).encode("utf-8")
            self._send(200, payload, "application/json; charset=utf-8")
        else:
            self._send(302, b"Redirigiendo al portal", headers={"Location": "/portal"})

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_POST(self) -> None:
        body = _read_body(self)
        self._record(body)
        path = urlsplit(self.path).path
        if path == "/beacon":
            try:
                data = json.loads(body.decode("utf-8")) if body else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send(400, b'{"error":"JSON no valido"}', "application/json; charset=utf-8")
                return
            log_event("beacon", client_ip=self.client_address[0], data=data)
            self._send(200, b'{"ok":true}', "application/json; charset=utf-8")
        elif path == "/inject":
            self._inject(body)
        else:
            self._send(302, b"Redirigiendo al portal", headers={"Location": "/portal"})

    def _inject(self, body: bytes) -> None:
        try:
            data = json.loads(body.decode("utf-8"))
            url = str(data["url"])
            payload = str(data.get("body", "")).encode("utf-8")
            content_type = str(data.get("content_type", "application/xml; charset=utf-8"))
            parsed = urlsplit(url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError("url debe ser HTTP o HTTPS absoluta")
            request = urllib.request.Request(url, data=payload, headers={"Content-Type": content_type}, method="POST")
            try:
                with urllib.request.urlopen(request, timeout=15) as response:
                    status = response.status
                    headers = dict(response.headers.items())
                    result = response.read(4001).decode("utf-8", errors="replace")[:4000]
            except urllib.error.HTTPError as response:
                status = response.code
                headers = dict(response.headers.items())
                result = response.read(4001).decode("utf-8", errors="replace")[:4000]
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                status, headers, result = 0, {}, str(exc)
            log_event("inject_result", target=url, status=status, headers=headers, response_body=result)
            response_json = json.dumps({"status": status, "headers": headers, "body": result}, ensure_ascii=False).encode()
            self._send(200, response_json, "application/json; charset=utf-8")
        except (KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send(400, json.dumps({"error": str(exc)}).encode(), "application/json; charset=utf-8")

    def log_message(self, fmt: str, *args: Any) -> None:
        return


class ThreadedHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True


def generate_certificate(cert_dir: Path, ip: str) -> tuple[Path, Path]:
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = cert_dir / "portal.crt", cert_dir / "portal.key"
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        import ipaddress as ipaddress_module

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ip)])
        now = dt.datetime.now(dt.timezone.utc)
        certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                       .public_key(private_key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(now - dt.timedelta(minutes=1))
                       .not_valid_after(now + dt.timedelta(days=365))
                       .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress_module.ip_address(ip))]), critical=False)
                       .sign(private_key, hashes.SHA256()))
        key_path.write_bytes(private_key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        return cert_path, key_path
    except ImportError:
        # La biblioteca estándar no genera X.509; si cryptography falta, usa OpenSSL.
        openssl = shutil.which("openssl")
        if not openssl:
            raise RuntimeError("No hay certificado; instala cryptography o asegúrate de tener openssl en PATH")
        command = [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key_path),
                   "-out", str(cert_path), "-days", "365", "-subj", "/CN=" + ip,
                   "-addext", "subjectAltName=IP:" + ip]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        if result.returncode:
            raise RuntimeError("openssl no pudo generar el certificado: " + result.stderr.strip())
        return cert_path, key_path


def make_https_server(ip: str, port: int, strict_tls: bool) -> ThreadedHTTPServer:
    server = ThreadedHTTPServer(("0.0.0.0", port), PortalHandler)
    cert, key = generate_certificate(BASE_DIR / "certs", ip)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    context.verify_mode = ssl.CERT_NONE
    original = server.get_request

    def get_request() -> tuple[ssl.SSLSocket, Any]:
        raw, address = original()
        try:
            return context.wrap_socket(raw, server_side=True), address
        except ssl.SSLError as exc:
            raw.close()
            if strict_tls:
                log_event("tls_handshake_error", source_ip=address[0], error=str(exc))
                # El socket se cierra y se acepta otra conexión sin detener el bucle.
                raise OSError("handshake TLS fallido") from exc
            raise
    server.get_request = get_request  # type: ignore[method-assign]
    return server


def run_server(server: socketserver.BaseServer, name: str) -> None:
    thread = threading.Thread(target=server.serve_forever, name=name, daemon=True)
    thread.start()
    log_event("server_started", server=name, address=str(server.server_address))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        validate_config(args)
    except ValueError as exc:
        parser.error(str(exc))
    if args.dry_run:
        print(f"Configuración válida: ip={args.ip} dns={not args.no_dns}:{args.dns_port} "
              f"http={not args.no_http}:{args.http_port} https={args.https}:{args.https_port}")
        return 0
    configure_logging()
    servers: list[socketserver.BaseServer] = []
    try:
        if not args.no_dns:
            dns = ThreadedUDPServer(("0.0.0.0", args.dns_port), DNSHandler)
            dns.lab_ip = args.ip
            servers.append(dns)
        if not args.no_http:
            servers.append(ThreadedHTTPServer(("0.0.0.0", args.http_port), PortalHandler))
        if args.https:
            servers.append(make_https_server(args.ip, args.https_port, args.strict_tls))
        for server in servers:
            run_server(server, type(server).__name__)
        log_event("ready", ip=args.ip)
        print(f"Portal listo en http://{args.ip}:{args.http_port}/portal. Ctrl+C para terminar.", flush=True)
        threading.Event().wait()
    except PermissionError as exc:
        LOGGER.error("Permiso denegado al abrir un puerto; en Windows usa una terminal elevada o un puerto >1024: %s", exc)
        return 2
    except OSError as exc:
        LOGGER.error("No se pudo abrir un puerto (ocupado o sin permisos): %s", exc)
        return 2
    except (RuntimeError, ssl.SSLError) as exc:
        LOGGER.error("No se pudo iniciar TLS: %s", exc)
        return 2
    except KeyboardInterrupt:
        pass
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
    log_event("stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
