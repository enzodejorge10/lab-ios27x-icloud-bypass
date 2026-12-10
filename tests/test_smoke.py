"""Pruebas de humo del protocolo DNS y de la interfaz HTTP."""
import json
import socket
import struct
import threading
import unittest
import urllib.error
import urllib.request

import portal


class SmokeTests(unittest.TestCase):
    def test_dns_a_and_aaaa(self):
        query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + portal.encode_name("example.test") + struct.pack("!HH", 1, 1)
        answer, name, qtype, result = portal.build_dns_response(query, "192.168.1.20")
        self.assertEqual((name, qtype, result), ("example.test", 1, "A"))
        self.assertEqual(struct.unpack_from("!H", answer, 6)[0], 1)
        self.assertEqual(answer[-4:], socket.inet_aton("192.168.1.20"))
        query6 = query[:-4] + struct.pack("!HH", 28, 1)
        answer6, _, _, result6 = portal.build_dns_response(query6, "192.168.1.20")
        self.assertEqual(result6, "AAAA")
        self.assertEqual(struct.unpack_from("!H", answer6, 6)[0], 0)

    def test_http_probe_portal_log_and_redirect(self):
        try:
            server = portal.ThreadedHTTPServer(("127.0.0.1", 0), portal.PortalHandler)
        except PermissionError as exc:
            self.skipTest(f"el entorno no permite sockets loopback: {exc}")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            with urllib.request.urlopen(base + "/hotspot-detect.html") as response:
                self.assertEqual(response.status, 200)
                self.assertIn("/portal", response.headers["Location"])
                self.assertNotEqual(response.read(), b"Success")
            with urllib.request.urlopen(base + "/portal") as response:
                self.assertIn(b"Captive Portal Lab", response.read())
            with urllib.request.urlopen(base + "/log") as response:
                events = json.loads(response.read())
                self.assertTrue(any(event.get("path") == "/portal" for event in events))
            try:
                urllib.request.urlopen(base + "/missing")
            except urllib.error.HTTPError as response:
                self.assertEqual(response.code, 302)
                self.assertEqual(response.headers["Location"], "/portal")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
