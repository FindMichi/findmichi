# SPDX-License-Identifier: Apache-2.0
"""CI helper: completes the first-run wizard of a local test server and prints a pairing code.

usage: pair.py <base-url> <data-dir> <label>
Only for throw-away CI instances (http://localhost).
"""
import base64, hashlib, hmac, re, secrets, struct, sys, time, urllib.parse, urllib.request, http.cookiejar

base, data, label = sys.argv[1], sys.argv[2], sys.argv[3]
assert base.startswith("http://localhost"), "local test servers only"
jar = http.cookiejar.CookieJar()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


op = urllib.request.build_opener(NoRedirect)
cookies = {}


def req(method, path, form=None):
    body = urllib.parse.urlencode(form).encode() if form else None
    r = urllib.request.Request(base + path, data=body, method=method)
    r.add_header("Origin", base)
    if cookies:
        r.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
    if body:
        r.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        resp = op.open(r)
    except urllib.error.HTTPError as e:
        resp = e
    for c in resp.headers.get_all("Set-Cookie") or []:
        k, v = c.split(";")[0].split("=", 1)
        if v:
            cookies[k] = v
        else:
            cookies.pop(k, None)
    if resp.status in (302, 303):
        return req("GET", resp.headers["Location"])
    return resp.read().decode()


csrf = lambda t: re.search(r'name="csrf" value="([^"]+)"', t).group(1)


def totp(s):
    key = base64.b32decode(s + "=" * (-len(s) % 8))
    h = hmac.new(key, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000)


t = req("GET", "/setup")
t = req("POST", "/setup", {"csrf": csrf(t), "token": open(data + "/setup.token").read().strip()})
pw = secrets.token_urlsafe(24)
t = req("POST", "/setup/account", {"csrf": csrf(t), "username": "ciadmin", "password": pw, "password2": pw})
sec = re.search(r'<p class="mono small">([A-Z2-7]+)</p>', t).group(1)
t = req("POST", "/setup/totp", {"csrf": csrf(t), "code": totp(sec)})
t = req("GET", "/pairing")
t = req("POST", "/pairing", {"csrf": csrf(t), "label": label, "ttl": "15"})
print(re.search(r'<p class="code mono">([^<]+)</p>', t).group(1))
