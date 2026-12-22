"""Minimal IPMSG (Feige/Feiq) presence codec used as a name fallback.

The classic 3.4.x clients also answer UDP 2425 presence queries with their
display name even when the ENet 9012 handshake never completes. This module
encodes the ENTRY probe and decodes the ANSWER/ENTRY reply so the native mode
can show a real name instead of a bare IP. It intentionally implements only
the handful of bytes needed for presence, matching the desktop ipmsg.ts codec:
headers are latin1/ASCII, and text is GBK unless the UTF-8 flag is set.
"""

import re

IPMSG_PORT = 2425
ENTRY = 1
ANSWER = 3
UTF8 = 0x800000

# Official 内网通 (shiyeline) keeps the IPMSG wire format but advertises the
# version as "1@shiyeline". The desktop codec accepts any "1@token"/"1_token"
# variant; matching it here is what lets the native fallback read the ANSWER
# that 3.4.3045 sends back over UDP 2425.
VENDOR_VERSION = "1@shiyeline"
VERSION = re.compile(r"^1(?:[@_][\x21-\x7e]{1,150})?$")

# version:number:user:host:command:body\0group\0 — only the first five
# delimiters are structural; body/group may contain colons.
_HEADER_FIELDS = 5


def encode_entry(number, user, host, nick, encoding="gbk", vendor=False):
    """Build an ENTRY presence packet carrying our own nick as the body.

    Vendored 内网通 peers may only answer an ENTRY that uses their version tag,
    so the caller can request either the plain IPMSG form or the vendor form.
    """
    def clean(value):
        return str(value).replace(":", "_").replace("\x00", "_")[:64]

    body = clean(nick)
    version = VENDOR_VERSION if vendor else "1"
    content = "%s:%d:%s:%s:%d:%s\0%s\0" % (
        version, number, clean(user), clean(host), ENTRY, body, "Teahouse",
    )
    return content.encode(encoding, "replace")


def decode_presence(data):
    """Return (mode, name) for an IPMSG ENTRY/ANSWER packet, else None.

    mode is command & 0xff. GBK is the default text encoding; the UTF-8 flag
    on the command selects UTF-8. A name is only returned when the packet is
    an ENTRY or ANSWER and the body carries text.
    """
    if not data or len(data) > 32768:
        return None
    fields = []
    start = 0
    for _ in range(_HEADER_FIELDS):
        end = data.find(b":", start)
        if end < 0 or end - start > 256:
            return None
        fields.append(data[start:end])
        start = end + 1
    version, number, _user, _host, raw_command = [f.decode("latin1") for f in fields]
    if VERSION.fullmatch(version) is None or not number.isdigit() or not raw_command.isdigit():
        return None
    command = int(raw_command)
    if command > 0xFFFFFFFF:
        return None
    encoding = "utf-8" if command & UTF8 else "gbk"
    try:
        tail = data[start:].decode(encoding, "strict")
    except UnicodeError:
        # Some legacy peers mislabel GBK bytes; retry as GB18030 (GBK superset).
        try:
            tail = data[start:].decode("gb18030", "strict")
        except UnicodeError:
            return None
    body = tail.split("\x00", 1)[0]
    mode = command & 0xFF
    if mode not in (ENTRY, ANSWER):
        return None
    name = body.strip()[:128]
    if not name:
        return None
    return mode, name
