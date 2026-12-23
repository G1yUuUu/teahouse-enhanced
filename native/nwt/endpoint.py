"""Private native-contact endpoint for the Teahouse test client. Commands arrive on its parent pipe."""

import base64
import errno
import hashlib
import ipaddress
import json
import os
import queue
import threading
import socket
import struct
import sys
import time
import uuid
from collections import OrderedDict
from contextlib import ExitStack
from pathlib import Path
from itertools import chain

sys.path.insert(0, str(Path(__file__).resolve().parent))
from native_transport import Transport
from ipmsg import IPMSG_PORT, decode_presence, encode_entry
from presence import PresenceChecks
from files import Files, OfflineOutbox, configured_directory
from images import Images, MAX_IMAGE
from groups import Groups
from wire import (
    PROBE_INSTANCE,
    TAGS,
    MAX_TEXT,
    active_send,
    doc,
    fields,
    message_number,
    parse_doc,
    probe,
    profile,
    profile_info,
    read_probe,
    read_content,
    text_doc,
    user_face,
    valid_id,
)
from wire_codec import decode_payload, encode_payload


def emit(event, **data):
    print(json.dumps(dict(event=event, **data), ensure_ascii=True, separators=(",", ":")), flush=True)


# Reasons why the native handshake has not produced a usable peer yet. Kept as a
# closed set so the parent process can log them without forwarding arbitrary data.
HANDSHAKE_STAGES = (
    "no-ready", "card-mismatch", "no-name", "ready", "complete", "compat", "name-2425",
    "ipmsg-probe", "ipmsg-reply", "ipmsg-decode", "profile-miss", "peer-2425",
)


MAX_CONTACTS = 4096
PRESENCE_TTL = 660
CACHED_PRESENCE_TTL = 150
CHAT_CONNECT_TIMEOUT = 16


def discovery_socket(address, port, reuse):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if reuse:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        # A whole routed office can answer the same refresh before the next tick.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
        sock.bind((address, port))
        sock.setblocking(False)
        return sock
    except OSError:
        sock.close()
        raise


class Endpoint:
    def __init__(self, conf):
        self.uid, self.nick = conf["uid"], conf["nick"][:128]
        if not valid_id(self.uid) or not self.nick:
            raise ValueError("identity")
        self.diagnostics = bool(conf.get("diagnostics"))
        # Legacy Classic builds (seen with 3.4.3045) open the ENet session and
        # send the 1000 profile but never send 1018 X_READY. Anchor registration
        # on the uid from UDP 9011 discovery instead of stalling at "no-ready".
        # Off by default; the desktop enables it for native mode.
        self.compat_legacy = bool(conf.get("compatLegacy"))
        # UDP 2425 presence fallback: classic clients answer an IPMSG ENTRY
        # query with their display name even when the ENet 9012 handshake never
        # completes. Native mode does not otherwise use 2425, so the socket is
        # free. This is the same channel that made Feige/Feiq mode show names.
        self.ipmsg = None
        self.ipmsg_seq = 0
        self.ipmsg_names = {}  # uid -> name already emitted from 2425
        self.next_ipmsg_probe = 0
        self.instance = uuid.uuid4().hex[:16]
        self.corp = hashlib.sha256(("teahouse-nwt-corp/" + self.uid).encode()).hexdigest()[:32]
        self.local_port, self.net_port = conf.get("discoveryPort", 9011), conf.get("enetPort", 9012)
        self.temporary_ranges = OrderedDict()
        self.scan_ranges = set()
        self.networks, self.targets = [], set()
        self.checks = PresenceChecks()
        self.present = {}  # UID -> IP, confirmed in this process
        self.unchecked = set()
        self.wanted = {}  # UID -> deadline for an on-demand chat connection
        self.opened = {}  # UID -> last time its conversation was opened; kept dialing until connected
        self.waiting = []
        self.last_manual_refresh = -10
        self.configure(conf)
        bind = conf.get("bind", "0.0.0.0")
        # Unicast and all outbound traffic stay on the selected IP. Linux
        # delivers directed broadcasts to a distinct local address.
        broadcast = None
        if conf.get("listenBroadcast"):
            nic = next((n for n in self.networks if str(n.ip) == bind), None)
            if not nic:
                raise ValueError("adapter-unavailable")
            if nic.network.prefixlen < 31:
                broadcast = str(nic.network.broadcast_address) if sys.platform == "linux" else "0.0.0.0"
        reuse = broadcast == "0.0.0.0"
        self.slots, self.by_uid, self.announced = {}, {}, {}
        self.pending_dials, self.retry_at = {}, {}
        self.awaiting_profiles = set()
        self.next_dial = 0
        self.seen, self.feedback_at = OrderedDict(), {}
        self.receipts = OrderedDict()
        # Release every acquired port on partial startup, including a busy ENet
        # port after both discovery sockets have been opened.
        with ExitStack() as startup:
            self.discovery = startup.enter_context(discovery_socket(bind, self.local_port, reuse))
            self.broadcast_listener = None
            if broadcast:
                self.broadcast_listener = startup.enter_context(
                    discovery_socket(broadcast, self.discovery.getsockname()[1], reuse)
                )
            self.net = Transport(bind, self.net_port)
            startup.callback(self.net.close)
            self.groups = Groups(self.uid, conf.get("stateFile"), emit, self.send_to)
            self.files = Files(bind, emit, self.send_to)
            startup.callback(self.files.close)
            self.files.direct_dir = configured_directory(conf)
            self.offline = OfflineOutbox(conf.get("offlineOutboxDir"), emit)
            startup.callback(self.offline.close)
            self.images = Images(bind, self.image_complete, self.request_image_reverse, self.avatar_complete)
            startup.pop_all()
        # Bind the 2425 presence socket on the same adapter. If another local
        # client already owns the port, skip the fallback quietly — native mode
        # discovery/chat must keep working regardless. NWT_NO_IPMSG lets the
        # test suite disable the fallback so parallel helper processes do not
        # share the wildcard 2425 port.
        try:
            if os.environ.get("NWT_NO_IPMSG"):
                raise OSError("ipmsg disabled")
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind((bind, IPMSG_PORT))
            sock.setblocking(False)
            self.ipmsg = sock
        except OSError:
            try:
                sock.close()
            except (OSError, UnboundLocalError):
                pass

        self.next_announce = 0
        self.cold_retries = 2
        self.next_heartbeat = 0

    def profile(self):
        return profile(self.nick, self.corp, self.files.port, self.images.port, allow_direct=bool(self.files.direct_dir))

    def configure(self, data):
        self.networks = []
        for n in data.get("interfaces", [])[:64]:
            try:
                net = ipaddress.ip_interface(n["address"] + "/" + n["netmask"])
                if net.version == 4 and net.network.prefixlen:
                    self.networks.append(net)
            except (ValueError, KeyError, TypeError):
                continue
        # Dedicated contacts and bare-IP entries from Teahouse are both unicast discovery targets.
        self.targets = set()
        for ip in data.get("targets", [])[:32] + data.get("manualPeers", [])[:100]:
            try:
                a = ipaddress.IPv4Address(ip)
                if not a.is_multicast and not a.is_unspecified and str(a) != "255.255.255.255":
                    self.targets.add(str(a))
            except (ValueError, TypeError):
                pass
        ranges = {self.scan_range(cidr) for cidr in data.get("scanRanges", [])[:20]}
        ranges.discard(None)
        for net in self.scan_ranges | ranges:
            self.temporary_ranges.pop(net, None)
        self.scan_ranges = ranges

    @staticmethod
    def scan_range(cidr):
        # Matches Teahouse's IPv4 host planner (up to 1022 usable hosts per range).
        try:
            net = ipaddress.IPv4Network(cidr, strict=False)
            return net if 22 <= net.prefixlen <= 30 else None
        except (ValueError, TypeError):
            return None

    def allowed(self, ip):
        adr = ipaddress.IPv4Address(ip)
        if any(adr == n.ip for n in self.networks) or adr.is_multicast or adr.is_unspecified:
            return False
        if ip in self.targets:
            return True
        def host_in(net):
            return adr in net and (net.prefixlen >= 31 or adr not in (net.network_address, net.broadcast_address))
        if any(host_in(n.network) for n in self.networks) or any(host_in(net) for net in self.scan_ranges):
            return True
        now = time.monotonic()
        return any(until > now and host_in(net) for net, until in self.temporary_ranges.items())

    def broadcast_for(self, ip):
        adr = ipaddress.IPv4Address(ip)
        return next(
            (str(n.network.broadcast_address) for n in self.networks if adr in n.network), "0.0.0.0"
        )

    def beacon(self, ip, kind=1, port=None):
        data = probe(
            kind, self.uid, self.instance, self.broadcast_for(ip), self.local_port, self.net_port
        )
        try:
            self.discovery.sendto(data, (ip, port or self.local_port))
        except OSError:
            pass

    def announce(self):
        for ip in {str(n.network.broadcast_address) for n in self.networks if n.network.prefixlen < 31}:
            self.beacon(ip)
        if self.cold_retries and not self.checks.addresses:
            self.cold_retries -= 1
            self.next_announce = time.monotonic() + 5
        else:
            self.next_announce = time.monotonic() + 300

    def restore_contacts(self, contacts):
        for uid, ip in contacts:
            if uid != self.uid and valid_id(uid):
                try:
                    address = ipaddress.IPv4Address(ip)
                except (ValueError, TypeError):
                    continue
                if str(address) == ip and uid not in self.present and uid not in self.by_uid:
                    self.checks.addresses[uid] = ip
                    self.unchecked.add(uid)
        self.checks.next_round = 0

    def should_probe(self, ip, now):
        if not self.allowed(ip):
            return False
        card = self.announced.get(ip)
        return not card or (card[0] not in self.by_uid and now - card[1] >= 60)

    def drop_presence(self, uid, ip):
        if self.present.get(uid) == ip:
            del self.present[uid]
        self.awaiting_profiles.discard(uid)
        self.wanted.pop(uid, None)
        self.retry_at.pop(ip, None)
        if uid not in self.by_uid:
            emit("offline", uid=uid)

    def discovery_packets(self):
        for sock in (self.discovery, self.broadcast_listener):
            if sock is None:
                continue
            for _ in range(128):
                try:
                    data, (ip, port) = sock.recvfrom(1024)
                except BlockingIOError:
                    break
                except ConnectionResetError:
                    # Winsock reports a probe to an offline UDP peer on the next receive.
                    continue
                if sock is self.broadcast_listener and not any(
                    ipaddress.IPv4Address(ip) in n.network for n in self.networks
                ):
                    continue
                yield data, ip, port

    def discover(self):
        announced_ips = set()
        for data, ip, port in self.discovery_packets():
            if not self.allowed(ip):
                continue
            card = read_probe(data)
            if not card:
                continue
            kind, uid, ports = card
            if uid == self.uid or kind not in (1, 2) or port != ports[0] or ports[1] < 1024:
                continue
            if ip not in self.announced and len(self.announced) >= MAX_CONTACTS:
                continue
            now = time.monotonic()
            active = self.slots.get(self.slot_for(uid))
            if active and active["ip"] != ip:
                continue
            previous = self.announced.get(ip)
            if previous and previous[0] != uid:
                for slot, peer in list(self.slots.items()):
                    if peer.get("uid") == previous[0] and peer["ip"] == ip:
                        self.net.drop(slot)
                        self.forget(slot)
                self.drop_presence(previous[0], ip)
            self.announced[ip] = (uid, now, ports[1])
            announced_ips.add(ip)
            self.checks.retry.pop(ip, None)
            if uid in self.checks.addresses:
                self.unchecked.discard(uid)
                old_ip = self.checks.addresses[uid]
                if old_ip != ip and self.announced.get(old_ip, (None,))[0] == uid:
                    self.announced.pop(old_ip)
                    self.retry_at.pop(old_ip, None)
                self.checks.addresses[uid] = ip
                if self.present.get(uid) != ip and not active:
                    # Classic often initiates its own session immediately after answering discovery.
                    self.retry_at[ip] = (now + 0.5, 3)
                    emit("present", uid=uid, ip=ip)
                    if self.groups.needs_connection(uid):
                        self.wanted[uid] = now + 60
                self.present[uid] = ip
            elif uid not in self.by_uid and uid not in self.awaiting_profiles:
                self.awaiting_profiles.add(uid)
                emit("discovered", uid=uid, ip=ip)
            if kind == 1:
                self.beacon(ip, 2, port)

        # Without a type-4 card, discovery may supply the last piece of an ENet handshake.
        if announced_ips:
            for slot, peer in self.slots.items():
                if peer["ip"] in announced_ips and not peer.get("uid"):
                    self.register(slot, peer)

    def ipmsg_tick(self, now):
        """Ask discovered peers for their name over UDP 2425 and read replies.

        Classic 3.4.x clients (notably 3.4.3045) answer an IPMSG ENTRY with an
        ANSWER carrying the display name, even if the ENet 9012 handshake never
        completes. This is the exact channel Feige/Feiq mode relies on. Names
        learned here are emitted via profileName and associated with the uid
        from UDP 9011 discovery, so the renderer can show a real name while
        online/chat state still requires the full handshake.
        """
        sock = self.ipmsg
        if sock is None:
            return
        # Drain replies first.
        for _ in range(128):
            try:
                data, (ip, _port) = sock.recvfrom(32768)
            except (BlockingIOError, ConnectionResetError):
                break
            except OSError:
                break
            # Diagnostic breadcrumbs are stage names only: no payload, name or
            # address is ever forwarded beyond the local diagnostic logger.
            if getattr(self, "diagnostics", False) and ip in self.announced:
                emit("handshake", ip=ip, stage="ipmsg-reply", slot=-1)
            parsed = decode_presence(data)
            if not parsed:
                continue
            if getattr(self, "diagnostics", False) and ip in self.announced:
                emit("handshake", ip=ip, stage="ipmsg-decode", slot=-1)
            _mode, name = parsed
            announced = self.announced.get(ip)
            if not announced:
                continue
            uid = announced[0]
            if not valid_id(uid) or uid == self.uid or name == ip:
                continue
            if self.ipmsg_names.get(uid) == name:
                continue
            self.ipmsg_names[uid] = name
            if len(self.ipmsg_names) > 4096:
                self.ipmsg_names.clear()
            # Record the name on any live slot too, so register() can complete
            # if the missing X_HANDSHARK was the only blocker.
            for slot, s in list(self.slots.items()):
                if s.get("ip") == ip and not s.get("name"):
                    s["name"] = name
                    # A name alone is not enough: the renderer only clears
                    # "waiting for profile" and enables chat on the `peer`
                    # event emitted by a successful register(). The 1000
                    # profile can be undecodable (profile-miss) on these classic
                    # builds, yet the slot may already hold a matched card+READY
                    # pair. Re-run register() now so that this peer becomes a
                    # real, sendable contact instead of a name-only placeholder.
                    self.register(slot, s)
            emit("profileName", uid=uid, ip=ip, name=name)
            if self.diagnostics:
                emit("handshake", ip=ip, stage="name-2425", slot=-1)
                if uid in getattr(self, "by_uid", {}):
                    emit("handshake", ip=ip, stage="peer-2425", slot=-1)
        # Periodically probe discovered peers that we have no name for yet.
        if now >= self.next_ipmsg_probe and self.announced:
            host = socket.gethostname()
            for ip, (uid, _t, _port) in list(self.announced.items()):
                if uid == self.uid or uid in self.ipmsg_names:
                    continue
                try:
                    self.ipmsg_seq = (self.ipmsg_seq + 1) & 0xFFFFFFFF or 1
                    # Send both dialects: ordinary Feige/Feiq accepts "1", while
                    # 内网通 3.4.x may only answer the "1@shiyeline" ENTRY. The
                    # decoder accepts either ANSWER form, so one reply is enough.
                    sock.sendto(encode_entry(self.ipmsg_seq, "teahouse", host, self.nick), (ip, IPMSG_PORT))
                    sock.sendto(encode_entry(self.ipmsg_seq, "teahouse", host, self.nick, vendor=True), (ip, IPMSG_PORT))
                    if getattr(self, "diagnostics", False):
                        emit("handshake", ip=ip, stage="ipmsg-probe", slot=-1)
                except OSError:
                    break
            self.next_ipmsg_probe = now + 3

    def dial_contacts(self, now):
        # A scan reply can be the only beacon from a routed peer. Retry locally
        # until it expires, pacing handshakes so chat and inbound connections progress.
        for slot, (_, started) in list(self.pending_dials.items()):
            if now - started >= 20:
                self.net.drop(slot)
                del self.pending_dials[slot]
        priority_ips = {self.present[u] for u in self.wanted if u in self.present}
        busy = {ip for ip, _ in self.pending_dials.values()}
        incomplete = set()
        for peer in self.slots.values():
            ip = peer["ip"]
            # Classic can leave one inbound direction waiting for READY after a rapid restart.
            # Allow one outbound direction for the selected contact while that handshake finishes.
            if peer.get("uid") or ip not in priority_ips or now - peer.get("progress", peer["at"]) < 7 or ip in incomplete:
                busy.add(ip)
            incomplete.add(ip)
        self.next_dial = now + 0.25
        if len(self.pending_dials) >= 64:
            return
        for uid, deadline in self.wanted.items():
            ip = self.checks.addresses.get(uid)
            if (uid not in self.present and now < deadline and ip and self.allowed(ip)
                    and now - self.checks.last_probe.get(ip, now) >= 2):
                self.beacon(ip)
                self.checks.last_probe[ip] = now
        attempted = []
        preferred = (self.present[u] for u in self.wanted if self.present.get(u) in self.announced)
        for ip in chain(preferred, self.announced):
            uid, seen, port = self.announced[ip]
            if uid in self.checks.addresses and uid not in self.wanted:
                continue
            if uid not in self.wanted and len(self.pending_dials) >= 48:
                break  # Leave room for a conversation the user has just opened.
            if ip in busy or uid in self.by_uid or now - seen >= PRESENCE_TTL:
                continue
            due, delay = self.retry_at.get(ip, (0, 3))
            if now < due or not self.allowed(ip):
                continue
            slot = self.net.connect(ip, port)
            self.retry_at[ip] = (now + delay, min(delay * 2, 60))
            if slot >= 0:
                self.pending_dials[slot] = (ip, now)
            attempted.append(ip)
            if len(attempted) >= 16 or len(self.pending_dials) >= 64:
                break
        # Put attempted contacts behind those that have not had their first turn.
        for ip in attempted:
            self.announced[ip] = self.announced.pop(ip)

    def send_slot(self, slot, cmd, xml):
        return self.net.send(slot, encode_payload(cmd, xml))

    def slot_for(self, uid):
        return self.by_uid.get(uid)

    def send_to(self, uid, cmd, xml):
        slot = self.slot_for(uid)
        return slot is not None and self.send_slot(slot, cmd, xml)

    def resolve(self, target):
        uid = target[4:] if target.startswith("nwt:") else None
        return next(
            (
                s
                for s in self.slots.values()
                if s.get("uid") and (s["uid"] == uid if uid else s["ip"] == target)
            ),
            None,
        )

    def forget(self, slot):
        s = self.slots.pop(slot, None)
        if not s or not s.get("uid") or self.slot_for(s["uid"]) != slot:
            return
        uid = s["uid"]
        for other, peer in self.slots.items():
            if peer.get("uid") == uid:
                self.by_uid[uid] = other
                return
        del self.by_uid[uid]
        self.present.pop(uid, None)
        self.groups.disconnected(uid)
        self.files.forget_pictures(uid)
        self.images.forget(uid)
        emit("offline", uid=uid)

    def offer_name(self, s, name):
        """Emit a display name learned from X_HANDSHARK even if the handshake stalls.

        Uses the uid learned from UDP 9011 discovery so the renderer can replace
        the placeholder IP. This is deliberately a separate event from "peer":
        it never flips online/presence/chat state, which still requires the full
        card + READY + name handshake to succeed.
        """
        if s.get("name_offered"):
            return
        uid = s.get("uid") or s.get("ready") or s.get("card")
        if not uid:
            announced = self.announced.get(s["ip"])
            uid = announced[0] if announced else None
        if not uid or not valid_id(uid) or name == s["ip"]:
            return
        s["name_offered"] = True
        emit("profileName", uid=uid, ip=s["ip"], name=name)

    def register_stage(self, slot, s, card, uid):
        """Classify why a handshake has not completed, for operator diagnostics.

        Throttled per slot: tick() retries handshakes continuously, so emitting on
        every attempt would flood the pipe. Only a changed stage is reported.
        """
        if not uid:
            stage = "no-ready"
        elif not card:
            stage = "no-ready"
        elif uid != card:
            stage = "card-mismatch"
        elif not s.get("name"):
            stage = "no-name"
        else:
            stage = "ready"
        if s.get("stage") != stage:
            s["stage"] = stage
            if getattr(self, "diagnostics", False):
                emit("handshake", ip=s["ip"], stage=stage, slot=slot)

    def register(self, slot, s):
        announced = self.announced.get(s["ip"])
        # The classic client can omit its type-4 card on the surviving direction
        # of a simultaneous connection. Match READY to the same advertised endpoint.
        card = s.get("card") or (announced[0] if announced and s["port"] == announced[2] else None)
        uid = s.get("ready")
        if not uid or uid != card or not s.get("name") or s.get("uid") == uid:
            # Legacy Classic builds (seen with 3.4.3045) open the ENet session
            # and send the 1000 profile but never send 1018 X_READY, so `uid` —
            # which only comes from READY — stays empty and the contact was
            # stuck showing its IP forever. When explicitly enabled, register on
            # the uid that UDP 9011 discovery already validated for this IP;
            # discovery is the identity anchor of the strict path too, so this
            # does not widen the trust boundary. Real conflicts are still
            # rejected: a differing READY/card, an already-bound slot or a
            # missing discovery anchor all fall through to the normal path.
            if (
                getattr(self, "compat_legacy", False) and not uid and s.get("name")
                and not s.get("uid") and announced and valid_id(announced[0])
                and (not s.get("card") or s.get("card") == announced[0])
            ):
                uid = announced[0]
                s["stage"] = "compat"
                if getattr(self, "diagnostics", False):
                    emit("handshake", ip=s["ip"], stage="compat", slot=slot)
            else:
                self.register_stage(slot, s, card, uid)
                return
        active = self.slot_for(uid)
        if active is not None and self.slots[active]["ip"] != s["ip"]:
            return
        announced = self.announced.get(s["ip"])
        if announced and announced[0] != uid:
            # A Classic client that restarted can finish its ENet READY with a
            # new node id before its UDP 9011 card refresh arrives. Adopt READY
            # as the identity anchor for this IP, just as discover() does when
            # a new card supersedes an old one; otherwise this slot stays
            # unnamed and every 1004 message from the peer is dropped.
            old = announced[0]
            for other, peer in list(self.slots.items()):
                if peer.get("uid") == old and peer["ip"] == s["ip"]:
                    self.net.drop(other)
                    self.forget(other)
            self.drop_presence(old, s["ip"])
            self.announced[s["ip"]] = (uid, time.monotonic(), announced[2])
            active = self.slot_for(uid)
        s["uid"] = uid
        # A second READY can arrive after the first connection has seen a revocation.
        # Conflicting profiles never turn on direct sending by themselves.
        if active is not None and s.get("directFile") != self.slots[active].get("directFile"):
            self.set_direct_permission(s, False)
        self.by_uid[uid] = slot
        self.present[uid] = s["ip"]
        self.checks.addresses[uid] = s["ip"]
        self.checks.retry.pop(s["ip"], None)
        self.unchecked.discard(uid)
        self.wanted.pop(uid, None)
        self.awaiting_profiles.discard(uid)
        self.retry_at.pop(s["ip"], None)
        self.publish_peer(s)
        # A peer that just came online may have queued offline files. Replay
        # them now instead of waiting for the next periodic tick.
        outbox = getattr(self, "offline", None)
        if outbox is not None and outbox.items:
            outbox.flush(uid, s["ip"], time.monotonic(), self.replay_offline)
        if active is None:
            self.groups.connected(uid)

    def publish_peer(self, s):
        active = self.slots[self.slot_for(s["uid"])]
        # A 3045 peer can complete card+READY+name registration while its 1000
        # profile never decodes (profile-miss). Those builds still speak the
        # standard file-transfer and window-nudge commands, so an unknown
        # capability set must not strip the contact down to chat + screenshots.
        # Only assume the defaults when no decodable 1000 was ever seen; an
        # explicit capability bit from a real profile always wins.
        caps_unknown = not s.get("profile_caps_seen")
        # Active/direct send is the classic 内网通 "主动发送": the sender pushes
        # the file into the receiver's fixed auto-receive directory without the
        # receiver clicking 接收. It is signalled by ACTIVE_SEND in the 1000/1003
        # profile. A 3045 peer can register (card+READY+name) while its profile
        # never decodes, so the bit is unavailable; just like file/group/nudge,
        # an unknown capability set must not strip this feature. Only an explicit
        # ACTIVE_SEND=0 from a decodable profile is authoritative.
        direct_file = bool(active.get("directFile"))
        if not s.get("profile_caps_seen") and not direct_file:
            direct_file = True
        emit(
            "peer",
            ip=s["ip"],
            uid=s["uid"],
            name=s["name"],
            file=bool(s.get("filePort")) or caps_unknown,
            directFile=direct_file,
            groupChat=s.get("groupChat", False) or caps_unknown,
            nudge=s.get("nudge", False) or caps_unknown,
            avatar=s["avatar"][1] if s.get("avatar") else None,
        )

    def set_direct_permission(self, s, enabled):
        s["directFile"] = enabled
        if not s.get("uid"):
            return
        # Classic can notify on either direction of a simultaneous connection.
        # Keep the other direction up to date even if this one disconnects.
        for peer in self.slots.values():
            if peer.get("uid") != s["uid"] or peer["ip"] != s["ip"]:
                continue
            if s.get("instance") and peer.get("instance") and s["instance"] != peer["instance"]:
                continue
            peer["directFile"] = enabled

    def can_request_direct(self, uid, ip):
        peer = self.slots.get(self.slot_for(uid))
        if not (peer and peer.get("uid") == uid and peer["ip"] == ip and self.allowed(ip)):
            return False
        # The sender pushes into the receiver's own auto-receive directory using
        # OUR TCP port (same as offer), so the peer's filePort is irrelevant.
        # Match publish_peer(): a decodable profile with ACTIVE_SEND=0 is the
        # only authoritative denial; unknown capability defaults to allowed.
        if peer.get("directFile"):
            return True
        return not peer.get("profile_caps_seen")

    def replay_offline(self, uid, ip, path, name, queue_key):
        """Replay a queued file with the 主动发送 upgrade enabled.

        Matches OfflineOutbox.flush's ``replay`` signature. The receiver's
        auto-receive directory decides whether the file lands without a click;
        if the upgrade is rejected the ordinary offer still works.
        """
        return self.files.offer(uid, ip, path, name, queue_key, direct=self.can_request_direct)

    def remember(self, key):
        if key in self.seen:
            return False
        self.seen[key] = True
        if len(self.seen) > 2048:
            self.seen.popitem(last=False)
        return True

    def feedback(self, s, kind, info):
        key = (s["uid"], kind)
        if time.monotonic() - self.feedback_at.get(key, -100) < 30:
            return
        self.feedback_at[key] = time.monotonic()
        self.send_to(s["uid"], 1004, text_doc(info, secrets_number()))

    def request_image_reverse(self, uid, ip, token):
        slot = self.slot_for(uid)
        peer = self.slots.get(slot)
        return bool(peer and peer["ip"] == ip and peer.get("filePort") and self.allowed(ip)
                    and self.send_slot(slot, 1019, doc("X_REVERSE_FILE_REQ", fields(TASK_ID=token))))

    def image_complete(self, uid, digest, data, reason=None, port=None):
        if data is not None:
            # Finish one verified image before starting the next, using small pipe records.
            view = memoryview(data)
            for offset in range(0, len(view), 48 * 1024):
                encoded = base64.b64encode(view[offset : offset + 48 * 1024]).decode("ascii")
                emit("imageChunk", uid=uid, key=digest, size=len(view), offset=offset, data=encoded)
            emit("image", uid=uid, key=digest, size=len(view))
            return
        emit("image", uid=uid, key=digest, reason=reason, port=port)
        slot = self.slot_for(uid)
        if slot is not None:
            self.feedback(self.slots[slot], "media", "消息中的图片未能显示，请用发送文件重发原图。")

    def avatar_complete(self, uid, digest, data, reason=None, port=None):
        emit("avatar", uid=uid, key=digest, data=base64.b64encode(data).decode("ascii") if data else None)

    def on_data(self, slot, s, payload):
        card = read_probe(payload)
        if card and card[0] == 4:
            if card[1] == self.uid or s.get("card", card[1]) != card[1]:
                self.net.drop(slot)
                self.forget(slot)
                return
            s["card"] = card[1]
            s["instance"] = payload[PROBE_INSTANCE].rstrip(b"\0")
            s["progress"] = time.monotonic()
            self.register(slot, s)
            return
        if len(payload) < 8:
            return
        size, cmd = struct.unpack_from("!II", payload)
        if size != len(payload) or cmd not in TAGS:
            return
        decoded = decode_payload(payload)
        root = parse_doc(cmd, decoded[1]) if decoded else None
        if root is None:
            if cmd == 1000 and getattr(self, "diagnostics", False):
                emit("handshake", ip=s["ip"], stage="profile-miss", slot=slot)
            return
        if cmd == 1000:
            # Older 3045 builds have been seen placing the display name outside
            # INFO/NAME. Accept the common alternatives before giving up.
            name = (
                root.findtext("INFO/NAME") or root.findtext("NAME") or
                root.findtext("USER_INFO/NAME") or root.findtext("USER/NAME") or ""
            ).strip()[:128]
            # The capability bits are independent of the nickname. A 3045 build
            # can advertise a normal feature set while encoding the name in a
            # path we do not recognise — dropping the whole packet because name
            # is empty used to strip file/nudge/group support as well, leaving
            # the contact with chat and screenshots only. Always decode and
            # apply the capabilities first; only the name offer is conditional.
            s["progress"] = time.monotonic()
            # A decodable 1000 packet is the authoritative source of capability
            # bits. Mark it so peers whose profile never decodes can still get
            # safe defaults in publish_peer() instead of losing every feature.
            s["profile_caps_seen"] = True
            try:
                port = socket.ntohs(int(root.findtext("NET/FILE_TRAN_TCP_PORT", "0")))
            except (ValueError, OverflowError):
                port = 0
            s.update(
                avatar=user_face(root.find("INFO/USER_FACE")),
                filePort=(
                    port
                    if 1024 <= port <= 65535 and root.findtext("FEATURE/FILE_TRAN", "") not in ("", "0")
                    else 0
                ),
                nudge=root.findtext("FEATURE/MAJOR") == "3"
                and root.findtext("FEATURE/MSG", "") not in ("", "0"),
                groupChat=root.findtext("FEATURE/QGROUP_MSG", "") not in ("", "0"),
            )
            self.set_direct_permission(s, active_send(root) is True)
            if not name:
                if getattr(self, "diagnostics", False):
                    emit("handshake", ip=s["ip"], stage="profile-miss", slot=slot)
                # Capabilities are applied even without a name; publish them on
                # the next successful register so features are not lost.
                self.register(slot, s)
                return
            # A 1000 X_HANDSHARK carries a trustworthy display name. The full
            # handshake additionally needs a type-4 card and a 1018 READY whose
            # uid matches. Some Classic builds (e.g. 3.4.3045) never finish that
            # exchange, which left the contact stuck showing its IP forever.
            # Surface the name as soon as it arrives, paired with the uid from
            # UDP 9011 discovery, WITHOUT claiming the peer is online/chat-ready.
            s["name"] = name
            self.offer_name(s, name)
            if s.get("uid"):
                self.publish_peer(s)
            self.register(slot, s)
            return
        if cmd == 1018:
            uid = root.findtext("USER_ID", "").lower()
            if valid_id(uid) and s.get("ready", uid) == uid:
                s["progress"] = time.monotonic()
                s["ready"] = uid
                self.register(slot, s)
            return
        # Permission can change between the profile and READY.
        enabled = active_send(root) if cmd == 1003 else None
        if enabled is not None:
            self.set_direct_permission(s, enabled)
        if not s.get("uid"):
            # A 3045 peer can deliver a 1004 on a session whose 1018 READY was
            # missing or whose 1000 profile never decoded. Try to anchor the
            # session from discovery (and the 2425 name fallback) before
            # dropping the message.
            if cmd in (1004, 3011) and getattr(self, "compat_legacy", False):
                announced = self.announced.get(s["ip"])
                if announced and valid_id(announced[0]) and not s.get("name"):
                    s["name"] = self.ipmsg_names.get(announced[0]) or s["ip"]
                self.register(slot, s)
            if getattr(self, "diagnostics", False) and not s.get("uid"):
                emit("handshake", ip=s["ip"], stage="message-no-session", slot=slot)
            if not s.get("uid"):
                return
        uid, ip = s["uid"], s["ip"]
        if cmd == 1017:
            # X_QUIT is for the client. Either of its two ENet directions can carry it.
            # A delayed quit from before a restart must leave the new instance connected.
            instance = s.get("instance")
            for other, peer in list(self.slots.items()):
                if peer.get("uid") != uid or peer["ip"] != ip:
                    continue
                if instance and peer.get("instance") and peer["instance"] != instance:
                    continue
                self.net.drop(other)
                self.forget(other)
            if uid not in self.by_uid and self.announced.get(ip, (None,))[0] == uid:
                self.announced.pop(ip)
                self.retry_at.pop(ip, None)
        elif cmd == 1003:
            name = (root.findtext("INFO/NAME") or root.findtext("NAME") or "").strip()[:128]
            face = root.find("USER_FACE")
            if face is None:
                face = root.find("INFO/USER_FACE")
            if face is not None:
                s["avatar"] = user_face(face)
            if name:
                s["name"] = name
            if name or face is not None or enabled is not None:
                self.publish_peer(s)
        elif cmd in (1004, 3011):
            num = message_number(root)
            gid = root.findtext("QGROUP_ID", "").lower() if cmd == 3011 else None
            if not num or (gid is not None and not self.groups.permits(gid, uid)):
                return
            if cmd == 1004:
                self.send_slot(slot, 1005, doc("X_SEND_MSG_ACK", fields(MSG_ID=num)))
            # Classic can restart its MSG_ID counter. Preserve distinct messages after reconnect.
            stamp = hashlib.sha256(root.findtext("MSG", "").encode()).hexdigest()[:16]
            if not self.remember((uid, cmd, gid, num, stamp)):
                return
            if root.findtext("HIDE_RECORD", "0") == "1":
                self.feedback(s, "private", "本次密聊未建立，请改发普通消息。")
                return
            kind, parts = read_content(root)
            if kind == "receipt":
                return
            if kind == "recall":
                # Acknowledge transport, but never replay retrieve.m or mark it as read.
                emit(
                    "message", uid=uid, ip=ip, gid=gid, num=num, stamp=stamp, name=s["name"],
                    text="", notice="native-recall-request",
                )
                return
            for part in parts:
                if part["kind"] == "image":
                    self.images.offer(uid, ip, s.get("filePort", 0), part)
                    del part["fileId"]
            text = "".join(p["text"] for p in parts if p["kind"] == "text")
            missing = any(p["kind"] == "unavailable" for p in parts)
            if (
                not gid
                and any(p["kind"] != "unavailable" for p in parts)
                and (kind == "requested" or root.findtext("RECEIPT") == "1")
            ):
                self.receipts[(uid, num)] = (text or "[图片]", kind == "requested")
                if len(self.receipts) > 256:
                    self.receipts.popitem(last=False)
            if missing:
                self.feedback(s, "media", "消息中有内容无法显示，如需发送原图，请用发送文件。")
            emit(
                "message",
                uid=uid,
                ip=ip,
                gid=gid,
                num=num,
                stamp=stamp,
                name=s["name"],
                text=text,
                parts=parts if any(p["kind"] != "text" for p in parts) else None,
            )
        elif cmd == 1005:
            num = message_number(root)
            if num:
                emit("ack", uid=uid, num=num)
        elif cmd == 1007:
            if root.findtext("TYPE") in ("0", "1", "2"):
                emit("nudge", uid=uid, ip=ip, name=s["name"])
        elif cmd == 1009:
            self.files.incoming(uid, ip, s.get("filePort", 0), root)
        elif cmd in (1010, 1011):
            self.files.operate(uid, cmd, root, ip)
        elif cmd == 1013:
            task = root.findtext("TASK_ID", "")
            if not task or len(task) > 64:
                return
            self.send_slot(slot, 1015, doc("X_OPERATE_RECV_FOLDER", fields(TASK_ID=task, OP=3)))
            self.feedback(s, "folder", "对方无法接收文件夹，请压缩后用发送文件重发。")
        elif 3000 <= cmd <= 3010:
            self.groups.receive(cmd, root, uid, s["name"])

    def tick(self):
        now = time.monotonic()
        if now >= self.next_announce:
            self.announce()
        self.discover()
        self.ipmsg_tick(now)
        self.checks.schedule(now, self.targets, self.by_uid)
        self.checks.send_due(now, self.should_probe, self.beacon)
        for kind, slot, ip, port, payload in self.net.events():
            if kind == 1:
                self.pending_dials.pop(slot, None)
                self.forget(slot)
                if not self.allowed(ip):
                    self.net.drop(slot)
                    continue
                self.slots[slot] = dict(ip=ip, port=port, at=now)
                self.net.send(
                    slot,
                    probe(
                        4,
                        self.uid,
                        self.instance,
                        self.broadcast_for(ip),
                        self.local_port,
                        self.net_port,
                    ),
                )
                self.send_slot(slot, 1000, self.profile())
                self.send_slot(slot, 1018, doc("X_READY", fields(USER_ID=self.uid, PARAM=0)))
            elif kind == 2:
                self.pending_dials.pop(slot, None)
                self.forget(slot)
            elif kind == 3 and slot in self.slots:
                s = self.slots[slot]
                self.on_data(slot, s, payload)
        # A UDP 9011 "present" event only proves reachability; it does not open
        # an ENet session. Keep every conversation the user has opened dialing
        # until register() succeeds, otherwise the UI shows "online" while file
        # offers queue as offline and inbound 1004 messages are dropped.
        opened = getattr(self, "opened", None)
        if opened:
            for uid, ts in list(opened.items()):
                if now - ts > 600:
                    opened.pop(uid, None)
                elif uid not in self.by_uid and uid in self.present:
                    self.prioritize(uid, now)
        if now >= self.next_dial and (self.awaiting_profiles or self.wanted or self.pending_dials):
            self.dial_contacts(now)
        for item in self.waiting[:]:
            deadline, needed, message = item
            if now >= deadline or all(uid in self.by_uid for uid in needed):
                self.waiting.remove(item)
                self.reply(message)
        if now >= self.next_heartbeat:
            for slot, s in list(self.slots.items()):
                if not self.allowed(s["ip"]) or (not s.get("uid") and now - s["at"] > 25):
                    self.net.drop(slot)
                    self.forget(slot)
                else:
                    self.send_slot(slot, 1016, doc("X_HEARTBEAT"))
            for ip, (uid, t, _) in list(self.announced.items()):
                ttl = CACHED_PRESENCE_TTL if uid in self.checks.addresses and uid not in self.by_uid else PRESENCE_TTL
                if now - t > ttl or not self.allowed(ip):
                    del self.announced[ip]
                    self.drop_presence(uid, ip)
            absent = []
            for uid in self.unchecked:
                ip = self.checks.addresses[uid]
                if not self.allowed(ip) or now - self.checks.last_probe.get(ip, now) >= 8 or (
                        ip in self.announced and self.announced[ip][0] != uid):
                    absent.append(uid)
            self.unchecked.difference_update(absent)
            for i in range(0, len(absent), 256):
                emit("absent", uids=absent[i:i + 256])
            self.wanted = {u: deadline for u, deadline in self.wanted.items() if deadline > now}
            # A simultaneous ENet connection can disappear after READY but before its first roster reply.
            for uid in self.by_uid:
                self.groups.synchronize(uid)
            self.feedback_at = {k: t for k, t in self.feedback_at.items() if now - t < 30}
            self.next_heartbeat = now + 5
        self.files.tick()
        # Replay queued offline files to peers that are reachable again. The
        # outbox paces itself (one attempt per second) and reuses the normal
        # Files.offer path, so progress/completion events flow as usual.
        outbox = getattr(self, "offline", None)
        if outbox is not None and outbox.items:
            outbox.expire(now)
            for uid in list(outbox.pending_uids()):
                ip = self.checks.addresses.get(uid) or self.present.get(uid)
                if uid in self.by_uid and ip:
                    outbox.flush(uid, ip, now, self.replay_offline)
                elif ip and self.allowed(ip):
                    # A queued file is a pending send just like a chat message.
                    # Without this, a peer that returns is only seen via UDP
                    # 9011 ("present"): dial_contacts skips known contacts that
                    # are not in `wanted`, so no ENet session is ever opened and
                    # by_uid never gains this uid -- the queued file then sits
                    # in the outbox forever. Keep the contact prioritized while
                    # files are waiting so the handshake (and register's flush)
                    # actually runs once the peer answers discovery again.
                    self.prioritize(uid, now)
        self.images.tick()

    def prioritize(self, uid, now):
        ip = self.checks.addresses.get(uid)
        if uid in self.by_uid or not ip or not self.allowed(ip):
            return False
        if self.wanted.get(uid, 0) <= now:
            if self.present.get(uid) != ip:
                self.retry_at.pop(ip, None)
                self.beacon(ip)
                self.checks.last_probe[ip] = now
            else:
                self.retry_at[ip] = (min(now + 0.5, self.retry_at.get(ip, (0, 3))[0]), 3)
            self.next_dial = 0
        self.wanted[uid] = now + CHAT_CONNECT_TIMEOUT
        return True

    def recipients(self, m):
        op, target = m.get("op"), m.get("target", "")
        if op in ("text", "sendImage", "offer", "nudge"):
            if target.startswith("nwt:"):
                return [target[4:]]
            if target.startswith("group:"):
                members = self.groups.items.get(target[6:], {}).get("members", ())
                return [uid for uid in members if uid in self.present]
        if op == "groupCreate":
            return m.get("invitees", ())
        if op == "groupAnswer":
            return [self.groups.items.get(m.get("gid"), {}).get("owner")]
        if op == "loadImage":
            return [m.get("uid")]
        return ()

    def submit(self, m):
        now = time.monotonic()
        needed = {u for u in self.recipients(m) if u != self.uid and self.prioritize(u, now)}
        if m.get("op") == "offer":
            # Offline files must be queued promptly, not after a 16s connect
            # timeout. prioritize() above still starts a dial attempt; if that
            # succeeds, register() replays the queued file on the live session.
            # command() sends immediately when a slot already exists.
            self.reply(m)
        elif needed and len(self.waiting) < 128:
            self.waiting.append((now + CHAT_CONNECT_TIMEOUT, needed, m))
        else:
            self.reply(m)

    def reply(self, m):
        try:
            result = self.command(m)
        except (OSError, ValueError, KeyError, TypeError):
            result = "file-unavailable" if m.get("op") in ("offer", "save") else "network"
        if "req" in m:
            emit("reply", req=m["req"], result=result)

    def command(self, m):
        op = m.get("op")
        if op == "cacheContacts":
            self.restore_contacts(m["contacts"])
            return "ok"
        if op == "openPeer":
            uid = m.get("uid")
            if valid_id(uid):
                self.opened[uid] = time.monotonic()
            self.prioritize(uid, time.monotonic())
            return "ok"
        if op == "refreshPresence":
            now = time.monotonic()
            if now - self.last_manual_refresh >= 10:
                self.checks.schedule(now, self.targets, self.by_uid, force=True)
                self.last_manual_refresh = now
            return "ok"
        if op == "loadAvatar":
            uid, digest = m.get("uid"), m.get("key")
            if not valid_id(uid) or not valid_id(digest):
                return "disabled"
            peer = self.slots.get(self.slot_for(uid))
            face = peer.get("avatar") if peer else None
            if face and face[1] == digest and self.allowed(peer["ip"]):
                self.images.load_avatar(uid, digest, peer["ip"], peer.get("filePort", 0), face[0])
            else:
                self.avatar_complete(uid, digest, None)
            return "ok"
        if op in ("loadImage", "imageUnsupported"):
            uid, digest = m.get("uid"), m.get("key")
            if not valid_id(uid) or not valid_id(digest):
                return "disabled"
            slot = self.slot_for(uid)
            if op == "loadImage":
                self.images.load(uid, digest, self.slots[slot]["ip"] if slot is not None else None)
            elif slot is not None and (uid, digest) in self.images.offers:
                self.feedback(self.slots[slot], "media", "消息中的图片未能显示，请用发送文件重发原图。")
            return "ok"
        if op == "configure":
            old_networks, old_targets, old_ranges = self.networks, self.targets, self.scan_ranges
            direct_changed = False
            if "directReceiveDir" in m:
                folder = configured_directory(m)
                with self.files.lock:
                    direct_changed = bool(folder) != bool(self.files.direct_dir)
                    self.files.direct_dir = folder
            self.configure(m)
            if self.networks != old_networks:
                self.next_announce = 0
            if self.networks != old_networks or self.targets != old_targets or self.scan_ranges != old_ranges:
                self.checks.next_round = 0
            nick = m.get("nick", self.nick)
            renamed = isinstance(nick, str) and nick.strip() and nick[:128] != self.nick
            if renamed:
                self.nick = nick[:128]
            if renamed or direct_changed:
                change = doc("X_CHANGE_INFO", profile_info(self.nick, bool(self.files.direct_dir)))
                for slot, peer in self.slots.items():
                    if peer.get("uid"):
                        self.send_slot(slot, 1003, change)
                    else:
                        self.send_slot(slot, 1000, self.profile())
            return "ok"
        if op == "scanRange":
            # The single-range button starts a scan before the settings window saves the CIDR.
            # This also permits replies to an explicitly requested one-off scan for its duration.
            net = self.scan_range(m.get("cidr"))
            if net is not None and net not in self.scan_ranges:
                self.temporary_ranges[net] = time.monotonic() + 300
                self.temporary_ranges.move_to_end(net)
                if len(self.temporary_ranges) > 20:
                    self.temporary_ranges.popitem(last=False)
            return "ok"
        if op == "probe":
            ip = m.get("ip", "")
            if self.allowed(ip):
                self.beacon(ip)
            return "ok"
        if op == "read":
            uid = m.get("uid")
            for num in m.get("nums", [])[:256]:
                entry = self.receipts.get((uid, num))
                if not entry:
                    continue
                text, modern = entry
                delivered = (
                    self.send_to(uid, 1004, text_doc(text, secrets_number(), receipt=True))
                    if modern
                    else self.send_to(uid, 1006, doc("X_SEND_RECEIPT", fields(MSG_ID=num)))
                )
                if delivered:
                    self.receipts.pop((uid, num), None)
            return "ok"
        if op == "groupAnswer":
            return self.groups.respond(m.get("gid"), m.get("accept") is True, self.nick)
        if op == "groupCreate":
            invitees = m.get("invitees")
            if not isinstance(invitees, list) or not 1 <= len(invitees) <= 32:
                return "group-unavailable"
            for uid in invitees:
                if not valid_id(uid):
                    return "group-unavailable"
                slot = self.slot_for(uid)
                if slot is None:
                    return "group-unavailable"
                peer = self.slots[slot]
                # Keep the gate consistent with publish_peer(): a 3045 peer can
                # register via card+READY+name while its 1000 profile never
                # decodes, leaving no explicit groupChat bit. Such peers still
                # speak the native QGROUP commands, so an unknown capability
                # set must not block group creation. Only an explicit groupChat
                # == False from a real profile is authoritative.
                if not (peer.get("groupChat") or not peer.get("profile_caps_seen")):
                    return "group-unavailable"
            return self.groups.create(m.get("name"), invitees, self.nick, m.get("gid"))
        if op == "answerDirectFile":
            return self.files.authorize_direct(m.get("key"), m.get("token"), m.get("directory"))
        if op == "direct":
            return self.files.request_direct(m.get("key"), self.can_request_direct)
        if op in ("save", "saveNew", "cancel", "decline"):
            return self.files.action(m.get("key"), op, m.get("path"))
        if op == "cancelOffline":
            outbox = getattr(self, "offline", None)
            key = m.get("key")
            return "ok" if outbox is not None and outbox.cancel(key) else "file-unavailable"
        target = m.get("target", "")
        if op in ("text", "sendImage"):
            text = m.get("text", "")
            num = m.get("num", "")
            if op == "text" and (
                not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT or "\0" in text
            ):
                return "invalid-text"
            if not num.isascii() or not num.isdigit() or not 0 < int(num) < 2**64:
                return "invalid-text"
            gid = target[6:] if target.startswith("group:") else None
            if gid is not None:
                g = self.groups.items.get(gid)
                if not g or not self.groups.permits(gid, self.uid):
                    return "disabled"
                others = [u for u in g["members"] if u != self.uid]
                reachable = [uid for uid in others if self.slot_for(uid) is not None]
                if not reachable:
                    return "members-offline"
            else:
                s = self.resolve(target)
                if not s:
                    return "peer-unreachable" if target.startswith("nwt:") else "disabled"
                others = reachable = [s["uid"]]
            image = None
            if op == "sendImage":
                digest = m.get("key")
                if not valid_id(digest) or not isinstance(m.get("path"), str):
                    return "file-unavailable"
                try:
                    fid = self.files.picture(m["path"], digest, MAX_IMAGE)
                except (ValueError, OSError):
                    return "file-unavailable"
                if fid is None:
                    return "offer-limit"
                image = (fid, digest)
            xml = text_doc(text, num, gid, image=image)
            delivered = [uid for uid in reachable if self.send_to(uid, 3011 if gid else 1004, xml)]
            if image:
                if delivered:
                    self.files.pictures[fid]["peers"] = {
                        uid: self.slots[self.slot_for(uid)]["ip"] for uid in delivered
                    }
                else:
                    del self.files.pictures[fid]
            if len(delivered) == len(others):
                return "ok"
            return "partial-group" if delivered else "network"
        s = self.resolve(target)
        if not s:
            # Offline file: the classic 内网通 client queues a file locally when
            # its peer is unreachable and pushes it over the ordinary 1009 offer
            # once that peer returns. Mirror this by staging the file bytes into
            # the persistent outbox; replay needs no change on the receiver.
            if op == "offer" and target.startswith("nwt:"):
                uid = target[4:]
                if valid_id(uid) and isinstance(m.get("path"), str):
                    outbox = getattr(self, "offline", None)
                    if outbox is not None:
                        # Remember the last known address so a peer that comes
                        # back with a new node id can still be matched on replay.
                        checks = getattr(self, "checks", None)
                        present = getattr(self, "present", None)
                        ip = (checks.addresses.get(uid) if checks is not None else None) or (
                            present.get(uid) if present is not None else None)
                        return outbox.enqueue(uid, os.path.basename(m["path"]), m["path"], ip=ip)
            return "peer-unreachable" if target.startswith("nwt:") else "disabled"
        # A 3045 peer can register via card+READY+name while its 1000 profile
        # never decodes, so the slot has no explicit filePort/nudge/groupChat
        # bits. publish_peer() already advertises those capabilities as enabled
        # for such "caps_unknown" peers; the send gates must match that contract
        # or the UI offers a button that the helper then rejects.
        caps_unknown = not s.get("profile_caps_seen")
        if op == "offer":
            # Sending uses OUR own TCP file port: we push a 1009 offer over ENet
            # and the receiver connects back to the port in our 1000 profile.
            # The peer's filePort is irrelevant here; gating on it rejected
            # every file to a profile-miss contact with "file-unavailable".
            return self.files.offer(s["uid"], s["ip"], m["path"])
        if op == "nudge" and (s.get("nudge") or caps_unknown):
            return (
                "ok"
                if self.send_to(s["uid"], 1007, doc("X_SEND_FLASH_SCREEN", fields(TYPE=1)))
                else "network"
            )
        return "disabled"

    def close(self):
        # A saved file can still have its completion receipt queued at shutdown.
        self.files.close()
        for slot in self.by_uid.values():
            self.send_slot(slot, 1017, doc("X_QUIT"))
        self.images.close()
        self.net.close()
        self.discovery.close()
        if self.broadcast_listener is not None:
            self.broadcast_listener.close()
        if getattr(self, "ipmsg", None) is not None:
            try:
                self.ipmsg.close()
            except OSError:
                pass
            self.ipmsg = None


def secrets_number():
    return uuid.uuid4().int & ((1 << 62) - 1) or 1


def read_commands(commands):
    # Windows select() accepts sockets only. Read the parent pipe off the network thread.
    pending = b""
    try:
        while True:
            chunk = os.read(0, 65536)
            if not chunk:
                return
            pending += chunk
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                if len(line) > 262144:
                    return
                commands.put(line)
            if len(pending) > 262144:
                return
    finally:
        commands.put(None)


def run():
    commands = queue.Queue(maxsize=32)
    threading.Thread(target=read_commands, args=(commands,), daemon=True).start()
    init = commands.get()
    if not init or len(init) > 65536:
        return
    conf = json.loads(init)
    endpoint = Endpoint(conf)
    try:
        for _ in range(conf.get("cacheBatches", 0)):
            line = commands.get()
            if not line:
                return
            batch = json.loads(line)
            if batch.get("op") != "cacheContacts":
                return
            endpoint.restore_contacts(batch["contacts"])
        emit("ready")
        # Re-announce restored offline files so the renderer can rebuild their
        # "waiting for peer" cards after a helper/app restart.
        outbox = getattr(endpoint, "offline", None)
        if outbox is not None:
            for item in list(outbox.items.values()):
                emit("fileQueued", key=item["key"], uid=item["uid"], name=item["name"], size=item["size"])
        for group in endpoint.groups.items.values():
            endpoint.groups.publish(group)
        while True:
            endpoint.tick()
            try:
                line = commands.get(timeout=0.018)
            except queue.Empty:
                continue
            if line is None:
                return
            m = json.loads(line)
            if m.get("op") == "stop":
                return
            endpoint.submit(m)
    finally:
        endpoint.close()


if __name__ == "__main__":
    try:
        run()
    except (OSError, ValueError, KeyError, ImportError) as e:
        emit(
            "error",
            reason=(
                "port-busy"
                if getattr(e, "errno", None) in (errno.EADDRINUSE, 10048) or str(e) == "enet-bind"
                else "network"
            ),
        )
