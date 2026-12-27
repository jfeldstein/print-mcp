"""Decides whose access token this is.

Anyone on the internet can send a token, so everything that can be checked here is checked before the
sign-in service is asked anything, and any doubt means nobody.
"""
import hashlib
import json
import sys
import time
from urllib.parse import urlsplit

import anyio
import httpx2
import jwt
from mcp.server.auth.provider import AccessToken, TokenVerifier

# Signed with a private key only: never HMAC, never "none".
ALGORITHMS = {"RS256": "RSA", "RS384": "RSA", "RS512": "RSA", "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
              "ES256": "EC", "ES384": "EC", "ES512": "EC", "EdDSA": "OKP"}
LEEWAY = 60             # seconds two clocks may differ
KEYS_FOR = 3600         # how long the service's signing keys are believed
RETRY_AFTER = 30        # the least time between two fetches of them, whatever tokens are sent
EMAIL_FOR = 600         # how long the service's answer about one token's email is believed
MAX_TOKEN, MAX_ANSWER = 8192, 256 << 10


def safe(url):
    """An https address, or plain http on this machine for tests."""
    u = urlsplit(url or "")
    return bool(u.hostname) and "@" not in u.netloc and (
        u.scheme == "https" or u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost"))


async def fetch(url, token=None):
    """A small JSON object from the sign-in service. No redirects, no proxy, and not for long."""
    if not safe(url):
        raise ValueError("not a safe address")
    headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
    if token:
        headers["Authorization"] = "Bearer " + token
    body = b""
    with anyio.fail_after(10):
        async with httpx2.AsyncClient(follow_redirects=False, trust_env=False, headers=headers) as client:
            async with client.stream("GET", url) as answer:
                if answer.status_code != 200:
                    raise ValueError("the sign-in service said %d" % answer.status_code)
                async for part in answer.aiter_raw():
                    body += part
                    if len(body) > MAX_ANSWER:
                        raise ValueError("the answer is too large")
    found = json.loads(body)
    if not isinstance(found, dict):
        raise ValueError("not a JSON object")
    return found


def person(people, email):
    """The name in the settings for this address, or None. Only plain letters are compared without case:
    folding others would let a look-alike address count as someone's."""
    if not isinstance(email, str) or not email.isascii():
        return None
    return next((name for known, name in people.items() if known.lower() == email.lower() and name), None)


class SignIn(TokenVerifier):
    def __init__(self, settings):
        self.settings = settings        # a function, so that removing a person takes effect at once
        self.lock = anyio.Lock()
        self.service, self.keys, self.emails = {}, {}, {}
        self.fetched = self.tried = float("-inf")

    async def verify_token(self, token):
        try:
            return await self.check(token)
        except Exception as e:
            # Never the message: it can hold the token.
            print("sign-in: refused after %s" % type(e).__name__, file=sys.stderr, flush=True)
            return None

    async def check(self, token):
        s = self.settings()
        if len(token) > MAX_TOKEN:
            return None
        # What the token says about itself. Nothing here is believed yet; it only spares the service junk.
        try:
            head = jwt.get_unverified_header(token)
            claims = jwt.decode(token, options={"verify_signature": False})
        except jwt.PyJWTError:
            return None
        audience = claims.get("aud")
        if (head.get("alg") not in ALGORITHMS or claims.get("iss") != s["issuer"]
                or s["resource"] not in (audience if isinstance(audience, list) else [audience])):
            return None
        if claims.get("sub_profile") == "ai_agent":     # WorkOS signs these for agents that no person stands behind
            return None

        key = await self.key(s["issuer"], head.get("kid"))
        if not key or key.get("kty") != ALGORITHMS[head["alg"]] or key.get("alg", head["alg"]) != head["alg"]:
            return None
        try:
            claims = jwt.decode(token, jwt.PyJWK(key, algorithm=head["alg"]).key, algorithms=[head["alg"]],
                                audience=s["resource"], issuer=s["issuer"], leeway=LEEWAY,
                                options={"require": ["exp", "iss", "aud", "sub"]})
        except jwt.PyJWTError:
            return None

        name = person(s["people"], await self.email(s, token, claims))
        if not name:
            return None
        return AccessToken(token=token, client_id=str(claims.get("client_id") or claims.get("azp") or ""), scopes=[],
                           expires_at=int(claims["exp"]) + LEEWAY, resource=s["resource"], subject=name)

    async def key(self, issuer, kid):
        """The service's signing key with this id. An unknown id has the keys fetched again, but not often."""
        def held():
            return self.keys.get(kid) if time.monotonic() - self.fetched < KEYS_FOR else None
        async with self.lock:
            if not held() and time.monotonic() - self.tried >= RETRY_AFTER:
                self.tried = time.monotonic()       # before asking, so a service that is down isn't asked for every token
                try:
                    found = await fetch(issuer.rstrip("/") + "/.well-known/openid-configuration")
                except ValueError:
                    found = await fetch(issuer.rstrip("/") + "/.well-known/oauth-authorization-server")
                if found.get("issuer") != issuer:
                    raise ValueError("the service names another issuer")
                keys = (await fetch(found["jwks_uri"]))["keys"]
                self.service = found
                self.keys = {k.get("kid"): k for k in keys if k.get("use", "sig") == "sig"}
                self.fetched = time.monotonic()
            return held()

    async def email(self, s, token, claims):
        """The person's verified email address, from the token or else from the service."""
        def verified(d):
            return d.get(s["email_claim"]) if d.get(s["verified_claim"]) in (True, "true") else None
        if s["email_claim"] in claims and s["verified_claim"] in claims:
            return verified(claims)
        mark, now = hashlib.sha256(token.encode()).digest(), time.monotonic()
        self.emails = {k: v for k, v in self.emails.items() if v[0] > now}
        if mark not in self.emails:
            info = await fetch(self.service.get("userinfo_endpoint"), token)
            if info.get("sub") != claims["sub"]:
                return None
            self.emails[mark] = now + EMAIL_FOR, verified(info)
        return self.emails[mark][1]
