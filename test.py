"""Tests against a real CUPS and a pretend sign-in service with real keys, over real connections and the SDK's own client.

CUPS runs as whoever runs this, from a temporary folder, with two queues: Paper is a network printer that keeps what it
is sent, and Stuck can print in color and on both sides but is paused, so its jobs wait to be looked at.
"""
import base64
import contextlib
import http.server
import json
import os
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HOME = Path(tempfile.mkdtemp(prefix="print-mcp-"))
SOCKET, CONFIG = HOME / "sock", HOME / "config.json"
os.environ.update(CUPS_SERVER=str(SOCKET), PRINT_CONFIG=str(CONFIG))

import cups
import httpx2
import jwt
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

import server

PDF, PNG = b"%PDF-1.4\n%made up\n", b"\x89PNG\r\n\x1a\nmade up"
KEY, OTHER_KEY = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
paper = []
running = contextlib.ExitStack()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(what):
    for _ in range(100):
        with contextlib.suppress(Exception):
            if found := what():
                return found
        time.sleep(0.05)
    raise AssertionError("waited too long")


class Printer(socketserver.StreamRequestHandler):
    def handle(self):
        paper.append(self.rfile.read())


def serve(listener):
    threading.Thread(target=listener.serve_forever, daemon=True).start()
    running.callback(listener.shutdown)
    return listener.server_address[1]


def start_cups():
    for d in ("root", "spool", "spool/tmp", "cache", "state", "root/ppd"):
        (HOME / d).mkdir()
    (HOME / "root/cups-files.conf").write_text(
        "ServerRoot {0}/root\nRequestRoot {0}/spool\nTempDir {0}/spool/tmp\nCacheDir {0}/cache\nStateDir {0}/state\n"
        "ErrorLog {0}/errors\nAccessLog {0}/access\nPageLog {0}/pages\nSystemGroup root\n".format(HOME))
    (HOME / "root/cupsd.conf").write_text(
        "Listen %s\nBrowsing Off\nPreserveJobHistory Yes\n<Location />\n  Order allow,deny\n  Allow all\n</Location>\n"
        "<Policy default>\n  <Limit Cancel-Job>\n    Require user @OWNER @SYSTEM\n  </Limit>\n  <Limit All>\n  </Limit>\n</Policy>\n" % SOCKET)
    running.callback(shutil.rmtree, HOME, ignore_errors=True)
    daemon = running.enter_context(subprocess.Popen(
        ["/usr/sbin/cupsd", "-f", "-c", HOME / "root/cupsd.conf", "-s", HOME / "root/cups-files.conf"], stderr=subprocess.DEVNULL))
    running.callback(daemon.terminate)
    cups.setServer(str(SOCKET))
    conn = wait_for(cups.Connection)
    conn.addPrinter("Paper", device="socket://127.0.0.1:%d" % serve(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Printer)), info="By the window", location="Library")
    driver = cups.PPD(conn.getServerPPD("drv:///sample.drv/generic.ppd"))
    driver.markOption("Option1", "True")        # it has the part that prints on both sides
    conn.addPrinter("Stuck", device="socket://127.0.0.1:9", ppd=driver)
    conn.enablePrinter("Paper")
    conn.disablePrinter("Stuck")
    for name in ("Paper", "Stuck"):
        conn.acceptJobs(name)
    return conn


class Service(http.server.BaseHTTPRequestHandler):
    """The sign-in service: discovery, keys, and whose token it is."""
    asked, info = [], {}

    def do_GET(self):
        self.asked.append(self.path)
        jwk = dict(json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key())), kid="one", use="sig", alg="RS256")
        answer = {"/.well-known/openid-configuration": {"issuer": ISSUER, "jwks_uri": ISSUER + "/jwks", "userinfo_endpoint": ISSUER + "/me"},
                  "/jwks": {"keys": [jwk]}, "/me": self.info}.get(self.path)
        self.send_response(200 if answer else 404)
        self.end_headers()
        self.wfile.write(json.dumps(answer).encode())

    def log_message(self, *a):
        pass


def configure(**changes):
    people = {"sam@example.test": "Sam", "kim@example.test": "Kim"}
    CONFIG.write_text(json.dumps({"oauth": {"issuer": ISSUER, "resource": ADDRESS + "/mcp", "people": people, **changes}}))


def token(key=KEY, kid="one", algorithm="RS256", **claims):
    c = {"iss": ISSUER, "aud": ADDRESS + "/mcp", "sub": "u1", "exp": int(time.time()) + 300, "email": "sam@example.test", "email_verified": True, **claims}
    return jwt.encode({k: v for k, v in c.items() if v is not None}, key, algorithm=algorithm, headers={"kid": kid})


def setUpModule():
    global CUPS, ISSUER, ADDRESS, SIGN_IN
    CUPS = start_cups()
    ISSUER = "http://127.0.0.1:%d" % serve(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Service))
    port = free_port()
    ADDRESS = "http://127.0.0.1:%d" % port
    configure()
    web = uvicorn.Server(uvicorn.Config(server.app(), host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=web.run, daemon=True).start()
    running.callback(setattr, web, "should_exit", True)
    wait_for(lambda: web.started)


def tearDownModule():
    running.close()


class Signed(unittest.IsolatedAsyncioTestCase):
    """Someone signed in, with the SDK's own client."""

    def setUp(self):
        configure()
        paper.clear()

    async def call(self, name, **arguments):
        async with httpx2.AsyncClient(headers={"Authorization": "Bearer " + token()}) as http_client:
            async with Client(streamable_http_client(ADDRESS + "/mcp", http_client=http_client)) as client:
                return await client.call_tool(name, arguments)

    async def ok(self, name, **arguments):
        r = await self.call(name, **arguments)
        self.assertFalse(r.is_error, r.content)
        return json.loads(r.content[0].text)

    async def refused(self, name, **arguments):
        r = await self.call(name, **arguments)
        self.assertTrue(r.is_error, r.content)
        return r.content[0].text

    def printed(self):
        return wait_for(lambda: paper and paper[0])

    def job(self, number):
        return CUPS.getJobAttributes(number)

    async def link(self, **more):
        return await self.ok("print_file", printer="Paper", title="A letter", **more)

    async def put(self, link, data):
        async with httpx2.AsyncClient() as c:
            return await c.put(link["put"], content=data, headers={"Authorization": link["authorization"]})

    async def test_the_printers_and_what_each_can_do(self):
        first, stuck = (await self.ok("list_printers"))["printers"]
        self.assertEqual((first["name"], first["description"], first["location"], first["state"]), ("Paper", "By the window", "Library", "idle"))
        self.assertEqual((stuck["name"], stuck["state"], stuck["problems"]), ("Stuck", "stopped", ["paused"]))
        self.assertTrue(stuck["color"] and stuck["two_sided"])
        self.assertNotIn("127.0.0.1", json.dumps([first, stuck]))       # where a printer is on the network stays here

    async def test_text_arrives_as_it_was_written(self):
        await self.ok("print_text", printer="Paper", text="Eggs, crème fraîche\n", title="Shopping")
        self.assertEqual(self.printed().decode(), "Eggs, crème fraîche\n")

    async def test_long_lines_break_between_words(self):
        await self.ok("print_text", printer="Paper", text="  " + "word " * 30 + "\n\n\tdone\n", title="x")
        lines = self.printed().decode().split("\n")
        self.assertTrue(all(len(line) <= 78 and set(line.split()) <= {"word", "done"} for line in lines), lines)
        self.assertEqual((lines[1][:6], lines[-3:]), ("  word", ["", "        done", ""]))

    async def test_text_is_never_taken_for_a_program(self):
        r = await self.ok("print_text", printer="Stuck", text="%!PS\nshowpage\n", title="x")
        self.assertEqual(self.job(r["job"])["document-format-supplied"], "text/plain")

    async def test_a_small_file_in_the_call_itself(self):
        await self.ok("print_file", printer="Paper", title="x", content_base64=base64.b64encode(PDF).decode())
        self.assertEqual(self.printed(), PDF)

    async def test_a_link_prints_what_is_sent_to_it_once(self):
        link = await self.link()
        first, second = await self.put(link, PNG), await self.put(link, PNG)
        self.assertEqual((first.status_code, second.status_code), (200, 404))
        self.assertEqual(self.printed(), PNG)

    async def test_a_link_ends(self):
        link = await self.link()
        for k, (_, person, order) in server.links.items():
            server.links[k] = time.time() - 1, person, order
        self.assertEqual((await self.put(link, PDF)).status_code, 404)

    async def test_a_link_ends_when_its_person_is_removed(self):
        link = await self.link()
        configure(people={"alex@example.test": "Alex"})
        self.assertEqual((await self.put(link, PDF)).status_code, 404)

    async def test_a_link_takes_no_other_kind_of_file(self):
        r = await self.put(await self.link(), b"%!PS\nshowpage\n")
        self.assertEqual((r.status_code, r.json()["error"]), (422, "only PDF, JPEG and PNG files can be printed"))
        self.assertEqual(paper, [])

    async def test_a_link_takes_no_file_over_the_limit(self):
        r = await self.put(await self.link(), PDF + bytes(server.MAX_FILE))
        self.assertEqual(r.status_code, 422)

    async def test_the_choices_reach_cups(self):
        r = await self.ok("print_file", printer="Stuck", title="Report\n", copies=2, two_sided=True, color=False, pages="1-3,5",
                          content_base64=base64.b64encode(PDF).decode())
        j = self.job(r["job"])
        self.assertEqual((j["copies"], j["sides"], j["print-color-mode"]), (2, "two-sided-long-edge", "monochrome"))
        self.assertEqual(j["page-ranges"], [(1, 3), (5, 5)])

    async def test_what_a_printer_cannot_do_is_said(self):
        self.assertIn("both sides", await self.refused("print_text", printer="Paper", text="x", title="x", two_sided=True))
        self.assertIn("in color", await self.refused("print_file", printer="Paper", title="x", color=True))
        self.assertIn("no printer", await self.refused("print_text", printer="../admin", text="x", title="x"))
        self.assertIn("copies", await self.refused("print_text", printer="Paper", text="x", title="x", copies=500))
        self.assertIn("pages", await self.refused("print_file", printer="Paper", title="x", pages="1 media=A0"))
        self.assertIn("base64", await self.refused("print_file", printer="Paper", title="x", content_base64="%%%"))
        self.assertIn("characters", await self.refused("print_text", printer="Paper", text=" ", title="x"))

    async def test_other_peoples_jobs_show_and_stay_theirs(self):
        cups.setUser("alex")
        theirs = CUPS.printFile("Stuck", __file__, "Alex's surprise", {})
        mine = (await self.ok("print_text", printer="Stuck", text="x", title="x"))["job"]
        found = (await self.ok("list_jobs", printer="Stuck"))["jobs"]
        jobs = {j["job"]: j["from_claude"] for j in found}
        self.assertEqual((jobs[theirs], jobs[mine]), (False, True))
        self.assertNotIn("surprise", json.dumps(found))
        self.assertIn("isn't a job of Claude's", await self.refused("cancel_job", job=theirs))

    async def test_canceling(self):
        r = await self.ok("print_text", printer="Stuck", text="x", title="Mistake")
        await self.ok("cancel_job", job=r["job"])
        past = {j["job"]: j["state"] for j in (await self.ok("list_jobs", finished=True))["jobs"]}
        self.assertEqual(past[r["job"]], "canceled")


class Door(unittest.TestCase):
    """Anyone on the internet."""

    def setUp(self):
        configure()

    def post(self, bearer=None, **headers):
        if bearer is not None:
            headers["Authorization"] = "Bearer " + bearer
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        return httpx2.post(ADDRESS + "/mcp", json=body, headers={"Accept": "application/json, text/event-stream", **headers})

    def test_it_says_where_to_sign_in(self):
        r = self.post()
        self.assertEqual(r.status_code, 401)
        where = ADDRESS + "/.well-known/oauth-protected-resource/mcp"
        self.assertIn('resource_metadata="%s"' % where, r.headers["www-authenticate"])
        found = httpx2.get(where).json()
        self.assertEqual((found["resource"], found["authorization_servers"]), (ADDRESS + "/mcp", [ISSUER]))

    def test_a_good_token(self):
        self.assertEqual(self.post(token()).status_code, 200)
        self.assertEqual(self.post(token(email="Sam@Example.test")).status_code, 200)

    def test_every_other_token_is_refused(self):
        public = KEY.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        with mock.patch.object(jwt.algorithms.HMACAlgorithm, "prepare_key", lambda self, key: key):     # which wouldn't sign with it
            forged = token(public, algorithm="HS256")
        bad = {"another key": token(OTHER_KEY), "an unknown key": token(OTHER_KEY, kid="two"),
               "signed with the public key": forged, "unsigned": token(None, algorithm="none"),
               "another issuer": token(iss="https://other.example.test"), "no expiry": token(exp=None), "expired": token(exp=int(time.time()) - 120),
               "the document server's token": token(aud="https://documents.example.test/mcp"), "no audience": token(aud=None),
               "a stranger": token(email="eve@example.test"), "a look-alike": token(email="\u212aim@example.test"),
               "an unverified address": token(email_verified=False), "an agent of its own": token(sub_profile="ai_agent"),
               "junk": "a.b.c", "huge": token(pad="x" * 9000)}
        for name, t in bad.items():
            with self.subTest(name):
                self.assertEqual(self.post(t).status_code, 401)

    def test_someone_just_removed(self):
        t = token()
        self.assertEqual(self.post(t).status_code, 200)
        configure(people={"alex@example.test": "Alex"})
        self.assertEqual(self.post(t).status_code, 401)

    def test_an_address_only_the_service_knows(self):
        for info, status in (({"sub": "u1", "email": "sam@example.test", "email_verified": True}, 200),
                             ({"sub": "u2", "email": "sam@example.test", "email_verified": True}, 401),
                             ({"sub": "u1", "email": "sam@example.test", "email_verified": False}, 401),
                             ({"sub": "u1", "email": "sam@example.test"}, 401)):
            Service.info = info
            t = token(email=None, email_verified=None, jti=json.dumps(info))
            with self.subTest(info):
                self.assertEqual(self.post(t).status_code, status)

    def test_junk_never_reaches_the_service(self):
        self.post(token())
        before = len(Service.asked)
        for _ in range(20):
            self.post(token(OTHER_KEY, kid="nine"))
            self.post(token(iss="https://other.example.test"))
            self.post("a.b.c")
        self.assertLessEqual(len(Service.asked) - before, 2)

    def test_other_sites_and_names(self):
        self.assertEqual(self.post(token(), Origin="https://evil.example.test").status_code, 403)
        self.assertEqual(self.post(token(), Host="evil.example.test").status_code, 421)
        self.assertEqual(self.post(token(), Origin="https://claude.ai").status_code, 200)

    def test_a_link_needs_its_key(self):
        for headers in ({}, {"Authorization": "Bearer"}, {"Authorization": "Bearer " + "x" * 43}, {"Authorization": "Bearer " + token()}):
            self.assertEqual(httpx2.put(ADDRESS + "/file", content=PDF, headers=headers).status_code, 404)

    def test_settings_that_are_not_safe(self):
        for bad in ({"issuer": "http://sign-in.example.test"}, {"resource": "https://print.example.test/"}, {"people": {}}, {"issuer": None}):
            configure(**bad)
            with self.subTest(bad), self.assertRaises(ValueError):
                server.settings()


if __name__ == "__main__":
    unittest.main()
