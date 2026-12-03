#!/usr/bin/env python3
"""AtlasRF virtual LoRa channel (IN865) + mesh test bridge.

Simulation channel for the AtlasRF firmware (sketch.ino, USE_MQTT_RADIO 1).
Each Wokwi node publishes its radio frames to a public MQTT broker; this
process delivers a frame only to the nodes that are "in range" of the
transmitter, after the time the packet would really spend on air.

What is specific to AtlasRF:
  * It understands the AtlasRF binary packet header (type, src, dst, id,
    ttl, hop) and shows it in the log. It never decrypts anything: the AES-128-GCM
    payload stays opaque, exactly as it would on the air.
  * It computes real LoRa time-on-air for every frame (Semtech formula,
    125 kHz bandwidth, CR 4/5) and uses it as the per-hop delay.
  * It rejects frames larger than the 255-byte LoRa payload limit.
  * Node ids map 1..4 -> A..D (MY_ID in the sketch).

Run:   python atlasrf_bridge.py --root <same string as NETWORK_ROOT>
Check: python atlasrf_bridge.py --selftest      (no network needed)
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import math
import random
import sys
import threading
from collections import Counter, deque
from typing import Dict, List, NamedTuple, Optional, Set, Tuple

try:
    import paho.mqtt.client as mqtt
except ImportError:  # --selftest still works without paho
    mqtt = None

# ---------------------------------------------------------------- AtlasRF protocol
DEFAULT_ROOT = "atlasrf-lab-CHANGE-ME"      # must equal NETWORK_ROOT in every sketch
NODES = ("A", "B", "C", "D")
ID_TO_NAME = {1: "A", 2: "B", 3: "C", 4: "D"}
BROADCAST = 0xFF
TYPES = {1: "MSG", 2: "GPS", 3: "SOS"}       # T_MSG, T_GPS (beacon), T_SOS
HDR_LEN, IV_LEN, TAG_LEN = 7, 12, 16         # type,src,dst,id(2),ttl,hop | IV | GCM tag
MIN_PACKET = HDR_LEN + IV_LEN + TAG_LEN
LORA_MAX_PAYLOAD = 255
LORA_BW_HZ = 125_000
LORA_CR = 1                                   # coding rate 4/5

# Who can hear whom. A-B-D and A-C-D matches the original two-path demo.
TOPOLOGIES: Dict[str, Dict[str, Set[str]]] = {
    "diamond": {"A": {"B", "C"}, "B": {"A", "D"}, "C": {"A", "D"}, "D": {"B", "C"}},
    "line":    {"A": {"B"}, "B": {"A", "C"}, "C": {"B", "D"}, "D": {"C"}},      # 3 hops A->D
    "ring":    {"A": {"B", "D"}, "B": {"A", "C"}, "C": {"B", "D"}, "D": {"A", "C"}},
    "full":    {n: {m for m in NODES if m != n} for n in NODES},                # all in range
}


class Header(NamedTuple):
    ptype: int
    src: int
    dst: int
    pid: int
    ttl: int
    hop: int


def parse_header(raw: bytes) -> Header:
    if len(raw) < MIN_PACKET:
        raise ValueError(f"{len(raw)} B is too short for an AtlasRF packet (min {MIN_PACKET} B)")
    return Header(raw[0], raw[1], raw[2], (raw[3] << 8) | raw[4], raw[5], raw[6])


def node_name(node_id: int) -> str:
    if node_id == BROADCAST:
        return "ALL"
    return ID_TO_NAME.get(node_id, f"N{node_id}")


def lora_airtime_ms(n_bytes: int, sf: int, bw_hz: int = LORA_BW_HZ, cr: int = LORA_CR,
                    preamble: int = 8, crc: bool = True, explicit_header: bool = True) -> float:
    """LoRa time-on-air in milliseconds (Semtech AN1200.13 formula)."""
    t_sym = (2 ** sf) / bw_hz
    de = 1 if t_sym > 0.016 else 0                      # low data rate optimisation
    ih = 0 if explicit_header else 1
    num = 8 * n_bytes - 4 * sf + 28 + (16 if crc else 0) - 20 * ih
    den = 4 * (sf - 2 * de)
    payload_syms = 8 + max(math.ceil(num / den) * (cr + 4), 0)
    return ((preamble + 4.25) * t_sym + payload_syms * t_sym) * 1000.0


# ---------------------------------------------------------------- bridge
class AtlasBridge:
    def __init__(self, args: argparse.Namespace, dry_run: bool = False) -> None:
        self.root = args.root.strip("/")
        self.host = args.host
        self.port = args.port
        self.keepalive = args.keepalive
        self.loss_pct = max(0.0, min(100.0, args.loss))
        self.extra_delay_ms = max(0, args.extra_delay_ms)
        self.sf = args.sf
        self.topo_name = args.topo
        self.graph: Dict[str, Set[str]] = {n: set(v) for n, v in TOPOLOGIES[args.topo].items()}
        self.down_nodes: Set[str] = set()
        self.down_links: Set[frozenset] = set()
        self.muted: Set[str] = set()
        self.stats: Counter = Counter()
        self.airtime_ms: Counter = Counter()
        self.lock = threading.RLock()
        self.dry_run = dry_run
        self.deliveries: List[Tuple[str, str]] = []     # filled in dry-run mode for the selftest
        self.client = None
        if not dry_run:
            client_id = f"atlasrf-bridge-{random.randrange(0x1000000):06x}"
            self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
            self.client.on_connect = self.on_connect
            self.client.on_message = self.on_message
            self.client.on_disconnect = self.on_disconnect

    # ---- topics
    @property
    def tx_topic(self) -> str:
        return f"{self.root}/air/tx"

    def rx_topic(self, node: str) -> str:
        return f"{self.root}/air/rx/{node}"

    # ---- MQTT callbacks
    def on_connect(self, client, userdata, flags, reason_code, properties) -> None:
        if not reason_code.is_failure:
            client.subscribe(self.tx_topic, qos=0)       # re-subscribes after every reconnect
            print(f"[MQTT] Connected to {self.host}:{self.port}; listening on {self.tx_topic}")
        else:
            print(f"[MQTT] Connection failed: {reason_code}")

    def on_disconnect(self, client, userdata, disconnect_flags, reason_code, properties) -> None:
        print(f"[MQTT] Disconnected: {reason_code} (the client will retry automatically)")

    def on_message(self, client, userdata, message) -> None:
        try:
            frame = json.loads(message.payload.decode("utf-8"))
            if not isinstance(frame, dict):
                raise TypeError("frame is not a JSON object")
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as exc:
            self.stats["malformed"] += 1
            print(f"[DROP] malformed MQTT payload: {exc}")
            return
        self.handle_frame(frame)

    # ---- the radio model
    def handle_frame(self, frame: dict) -> None:
        src = str(frame.get("src", "")).upper()
        prev = str(frame.get("prev", src)).upper()
        fid = str(frame.get("id", "?"))
        if src not in NODES or prev not in NODES or not isinstance(frame.get("p"), str):
            self.stats["malformed"] += 1
            print("[DROP] malformed frame (unknown src/prev or missing packet)")
            return
        try:
            raw = bytes.fromhex(frame["p"])
        except ValueError:
            self.stats["malformed"] += 1
            print(f"[DROP] {fid}: packet is not valid hex")
            return
        if len(raw) > LORA_MAX_PAYLOAD:
            self.stats["too_big"] += 1
            print(f"[DROP] {prev} frame {fid}: {len(raw)} B exceeds the {LORA_MAX_PAYLOAD} B LoRa payload limit")
            return
        try:
            hdr = parse_header(raw)
        except ValueError as exc:
            self.stats["malformed"] += 1
            print(f"[DROP] {prev} frame {fid}: {exc}")
            return
        tname = TYPES.get(hdr.ptype, f"T{hdr.ptype}")

        with self.lock:
            if src in self.down_nodes or prev in self.down_nodes:
                self.stats["blocked_tx"] += 1
                print(f"[DROP] {prev} {tname} {fid}: source/last-hop node is marked OFFLINE")
                return
            airtime = lora_airtime_ms(len(raw), self.sf)
            self.airtime_ms[prev] += airtime                 # prev is who actually keyed the radio
            self.stats["frames"] += 1
            self.stats[f"type_{tname}"] += 1
            self.stats["bytes"] += len(raw)
            if ID_TO_NAME.get(hdr.src) not in (None, src):
                self.stats["src_mismatch"] += 1              # e.g. a relayed !inject test packet
            delay_s = (airtime + self.extra_delay_ms) / 1000.0
            detail = (f"{tname}  {node_name(hdr.src)}->{node_name(hdr.dst)}  id={hdr.pid} "
                      f"ttl={hdr.ttl} hop={hdr.hop}  {len(raw)} B  {airtime:.0f} ms")
            delivered = 0
            for nb in sorted(self.graph[prev]):
                if nb == prev or nb == src:
                    continue
                if nb in self.down_nodes:
                    self.stats["node_down_drop"] += 1
                    print(f"[DROP] {prev} -> {nb}: node is OFFLINE")
                    continue
                if frozenset((prev, nb)) in self.down_links:
                    self.stats["link_down_drop"] += 1
                    print(f"[DROP] {prev} -> {nb}: virtual link is DOWN")
                    continue
                if random.random() < self.loss_pct / 100.0:
                    self.stats["radio_loss"] += 1
                    print(f"[LOSS] {prev} -X-> {nb}: simulated packet loss ({tname} id={hdr.pid})")
                    continue
                payload = json.dumps(frame, separators=(",", ":"))
                self._send_later(delay_s, self.rx_topic(nb), payload, prev, nb, detail, tname)
                delivered += 1
            self.stats["fanouts"] += delivered
            if delivered == 0 and tname not in self.muted:
                print(f"[AIR] {prev} emitted {detail}; nobody received it")

    def _send_later(self, delay_s: float, topic: str, payload: str, sender: str,
                    receiver: str, detail: str, tname: str) -> None:
        if self.dry_run or delay_s <= 0:
            self._publish(topic, payload, sender, receiver, detail, tname)
            return
        timer = threading.Timer(delay_s, self._publish, args=(topic, payload, sender, receiver, detail, tname))
        timer.daemon = True
        timer.start()

    def _publish(self, topic: str, payload: str, sender: str, receiver: str, detail: str, tname: str) -> None:
        if self.dry_run:
            self.deliveries.append((sender, receiver))
            return
        info = self.client.publish(topic, payload, qos=0, retain=False)
        if info.rc == mqtt.MQTT_ERR_SUCCESS:
            with self.lock:
                self.stats[f"rx_{receiver}"] += 1
            if tname not in self.muted:
                print(f"[AIR] {sender} ~~~> {receiver}  {detail}")
        else:
            print(f"[MQTT] Publish failed for {sender}->{receiver}: rc={info.rc}")

    # ---- lifecycle
    def start(self) -> None:
        print("=" * 72)
        print(" ATLASRF - virtual LoRa channel (IN865 mesh simulator)")
        print(" Nodes: A, B, C, D = MY_ID 1..4 | packets: MSG, GPS beacon, SOS")
        print(f" Topology: {self.topo_name} | LoRa: SF{self.sf}, BW 125 kHz, CR 4/5")
        print(f" MQTT: {self.host}:{self.port} | root topic: {self.root}")
        print(f" Per-hop loss: {self.loss_pct:.1f}% | extra delay: {self.extra_delay_ms} ms (on top of airtime)")
        if "CHANGE-ME" in self.root:
            print(" WARNING: the topic root is still the placeholder. The broker is public, so pick your")
            print("          own random string in every sketch (NETWORK_ROOT) and pass it with --root.")
        print(" Type 'help' for controls. Keep this window open during the demo.")
        print("=" * 72)
        self.client.connect(self.host, self.port, self.keepalive)
        self.client.loop_start()
        try:
            while True:
                try:
                    line = input("bridge> ").strip()
                except EOFError:
                    break
                if line and not self.run_command(line):
                    break
        except KeyboardInterrupt:
            print("\n[EXIT] Stopping bridge...")
        finally:
            self.client.loop_stop()
            self.client.disconnect()

    # ---- operator commands; returns False to quit
    def run_command(self, line: str) -> bool:
        parts = line.split()
        cmd = parts[0].lower()
        if cmd in {"quit", "exit"}:
            return False
        if cmd == "help":
            print(HELP)
        elif cmd == "status":
            self.print_status()
        elif cmd == "stats":
            self.print_stats()
        elif cmd == "path" and len(parts) == 3:
            self.print_path(parts[1].upper(), parts[2].upper())
        elif cmd in {"down", "up"} and len(parts) == 2:
            node = parts[1].upper()
            if node not in NODES:
                print("Use one of: A, B, C, D")
                return True
            with self.lock:
                (self.down_nodes.add if cmd == "down" else self.down_nodes.discard)(node)
            print(f"[CONTROL] Node {node} is now {'OFFLINE' if cmd == 'down' else 'ONLINE'}")
            self.print_path("A", "D")
        elif cmd == "link" and len(parts) == 4 and parts[3].lower() in {"up", "down"}:
            a, b, state = parts[1].upper(), parts[2].upper(), parts[3].lower()
            if a not in NODES or b not in NODES or a == b:
                print("Use two different node IDs from A, B, C, D")
                return True
            with self.lock:
                (self.down_links.add if state == "down" else self.down_links.discard)(frozenset((a, b)))
            print(f"[CONTROL] Link {a}<->{b} is now {state.upper()}")
        elif cmd == "topo" and len(parts) == 2 and parts[1].lower() in TOPOLOGIES:
            with self.lock:
                self.topo_name = parts[1].lower()
                self.graph = {n: set(v) for n, v in TOPOLOGIES[self.topo_name].items()}
            print(f"[CONTROL] Topology is now '{self.topo_name}'")
            self.print_path("A", "D")
        elif cmd == "sf" and len(parts) == 2:
            try:
                value = int(parts[1])
                if not 7 <= value <= 12:
                    raise ValueError
                self.sf = value
                print(f"[CONTROL] Spreading factor SF{value}: a 56 B SOS now takes "
                      f"{lora_airtime_ms(56, value):.0f} ms on air per hop")
            except ValueError:
                print("SF must be an integer from 7 to 12")
        elif cmd == "loss" and len(parts) == 2:
            try:
                value = float(parts[1])
                if not 0 <= value <= 100:
                    raise ValueError
                self.loss_pct = value
                print(f"[CONTROL] Per-hop loss set to {value:.1f}%")
            except ValueError:
                print("Loss must be a number between 0 and 100")
        elif cmd == "delay" and len(parts) == 2:
            try:
                value = int(parts[1])
                if not 0 <= value <= 60000:
                    raise ValueError
                self.extra_delay_ms = value
                print(f"[CONTROL] Extra per-hop delay set to {value} ms (on top of airtime)")
            except ValueError:
                print("Delay must be an integer between 0 and 60000")
        elif cmd in {"mute", "unmute"} and len(parts) == 2:
            which = parts[1].upper()
            names = set(TYPES.values()) if which == "ALL" else {which}
            if not names <= set(TYPES.values()):
                print("Use: gps, msg, sos or all")
                return True
            self.muted = (self.muted | names) if cmd == "mute" else (self.muted - names)
            print(f"[CONTROL] Muted in the log: {', '.join(sorted(self.muted)) or 'nothing'}")
        else:
            print("Unknown command. Type 'help'.")
        return True

    # ---- views
    def neighbours(self, node: str) -> Set[str]:
        return {
            n for n in self.graph.get(node, set())
            if n not in self.down_nodes and node not in self.down_nodes
            and frozenset((node, n)) not in self.down_links
        }

    def print_path(self, source: str, target: str) -> None:
        if source not in NODES or target not in NODES:
            print("Use node IDs A, B, C, D")
            return
        if source in self.down_nodes or target in self.down_nodes:
            print(f"[PATH] {source} -> {target}: no route (source or destination offline)")
            return
        queue = deque([[source]])
        visited = {source}
        while queue:
            path = queue.popleft()
            if path[-1] == target:
                print(f"[PATH] {' -> '.join(path)} ({len(path) - 1} hop(s))")
                return
            for nxt in sorted(self.neighbours(path[-1])):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(path + [nxt])
        print(f"[PATH] {source} -> {target}: NO ROUTE")

    def print_status(self) -> None:
        with self.lock:
            for node in NODES:
                state = "OFFLINE" if node in self.down_nodes else "ONLINE"
                ns = ",".join(sorted(self.neighbours(node))) or "-"
                print(f"  Node {node} (MY_ID {NODES.index(node) + 1}): {state:7} | in range of: {ns}")
            print(f"  Topology: {self.topo_name} | SF{self.sf}, BW 125 kHz, CR 4/5")
            print(f"  Loss: {self.loss_pct:.1f}% | extra delay: {self.extra_delay_ms} ms")
            links = sorted("-".join(sorted(e)) for e in self.down_links)
            print(f"  Disabled links: {', '.join(links) if links else 'none'}")
            print(f"  Muted in log: {', '.join(sorted(self.muted)) or 'nothing'}")

    def print_stats(self) -> None:
        with self.lock:
            if not self.stats:
                print("  no traffic yet")
                return
            print("  Frames on air: %d (%d bytes) | MSG %d, GPS %d, SOS %d" % (
                self.stats["frames"], self.stats["bytes"],
                self.stats["type_MSG"], self.stats["type_GPS"], self.stats["type_SOS"]))
            print("  Deliveries: %d | loss %d | link-down %d | node-down %d | blocked %d" % (
                self.stats["fanouts"], self.stats["radio_loss"], self.stats["link_down_drop"],
                self.stats["node_down_drop"], self.stats["blocked_tx"]))
            print("  Rejected: malformed %d | over 255 B %d" % (self.stats["malformed"], self.stats["too_big"]))
            print("  Airtime used per node (ms): " + ", ".join(
                f"{n}={self.airtime_ms[n]:.0f}" for n in NODES))


HELP = """Commands:
  status                 show nodes, links, LoRa settings
  stats                  traffic counters and airtime per node
  path A D               show shortest available path
  down B / up B          simulate a node failure / recovery
  link A C down|up       disable / restore one virtual radio link
  topo diamond|line|ring|full   change who is in range of whom
  sf 7..12               LoRa spreading factor (changes airtime per hop)
  loss 10                per-hop packet-loss percentage (0-100)
  delay 250              extra per-hop delay in ms, on top of airtime
  mute gps|msg|sos|all   hide those frame types in the log (still routed)
  unmute gps|msg|sos|all
  help / quit"""


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="AtlasRF virtual LoRa channel bridge")
    p.add_argument("--root", default=DEFAULT_ROOT,
                   help=f"MQTT topic root; must match NETWORK_ROOT in every ESP32 sketch (default: {DEFAULT_ROOT})")
    p.add_argument("--host", default="broker.hivemq.com", help="MQTT broker host (the sketches' MQTT_HOST must match)")
    p.add_argument("--port", type=int, default=1883, help="MQTT TCP port")
    p.add_argument("--keepalive", type=int, default=60, help="bridge MQTT keepalive in seconds")
    p.add_argument("--loss", type=float, default=0.0, help="per-hop packet-loss percentage")
    p.add_argument("--extra-delay-ms", type=int, default=0, help="extra per-hop delay on top of LoRa airtime")
    p.add_argument("--sf", type=int, default=7, choices=range(7, 13), metavar="7-12", help="LoRa spreading factor")
    p.add_argument("--topo", default="diamond", choices=sorted(TOPOLOGIES), help="who is in range of whom")
    p.add_argument("--selftest", action="store_true", help="run offline logic checks and exit")
    return p.parse_args(argv)


# ---------------------------------------------------------------- offline self-test
def _frame(ptype: int, src_id: int, dst_id: int, pid: int, ttl: int, hop: int,
           payload_len: int, prev: Optional[str] = None) -> dict:
    body = bytes(random.getrandbits(8) for _ in range(IV_LEN + payload_len + TAG_LEN))
    raw = bytes([ptype, src_id, dst_id, pid >> 8, pid & 0xFF, ttl, hop]) + body
    src = ID_TO_NAME[src_id]
    return {"src": src, "prev": prev or src, "id": f"{src}-{pid}", "p": raw.hex()}


def selftest() -> int:
    failures = 0

    def check(name: str, ok: bool) -> None:
        nonlocal failures
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
        failures += 0 if ok else 1

    def run(bridge: AtlasBridge, frame: dict) -> List[Tuple[str, str]]:
        bridge.deliveries.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            bridge.handle_frame(frame)
        return sorted(bridge.deliveries)

    def cmd(bridge: AtlasBridge, line: str) -> str:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            bridge.run_command(line)
        return buf.getvalue()

    b = AtlasBridge(parse_args([]), dry_run=True)
    sos_a = _frame(3, 1, 0xFF, 500, 3, 0, 21)
    print("AtlasRF bridge self-test")
    check("airtime formula: 10 B at SF7/125 kHz is about 41.2 ms",
          abs(lora_airtime_ms(10, 7) - 41.2) < 0.5)
    check("a 56 B SOS gets slower as SF rises",
          lora_airtime_ms(56, 7) < lora_airtime_ms(56, 9) < lora_airtime_ms(56, 12))
    check("diamond: A's broadcast reaches B and C", run(b, sos_a) == [("A", "B"), ("A", "C")])
    check("diamond: B's relay of A's frame reaches only D",
          run(b, _frame(3, 1, 0xFF, 500, 2, 1, 21, prev="B")) == [("B", "D")])
    cmd(b, "down B")
    check("B offline: A's frame reaches only C", run(b, _frame(1, 1, 4, 501, 3, 0, 5)) == [("A", "C")])
    check("B offline: a frame relayed by B is blocked",
          run(b, _frame(1, 1, 4, 502, 2, 1, 5, prev="B")) == [])
    cmd(b, "up B")
    cmd(b, "link A C down")
    check("link A-C down: A's frame reaches only B", run(b, _frame(1, 1, 4, 503, 3, 0, 5)) == [("A", "B")])
    cmd(b, "link A C up")
    cmd(b, "topo line")
    check("line topology: A reaches only B", run(b, _frame(1, 1, 4, 504, 3, 0, 5)) == [("A", "B")])
    check("line topology: path A->D is 3 hops", "3 hop" in cmd(b, "path A D"))
    cmd(b, "topo diamond")
    check("frames over 255 B are rejected", run(b, _frame(1, 1, 4, 505, 3, 0, 230)) == [])
    check("invalid hex is rejected", run(b, {"src": "A", "prev": "A", "id": "A-1", "p": "zz"}) == [])
    check("too-short packet is rejected", run(b, {"src": "A", "prev": "A", "id": "A-2", "p": "0102"}) == [])
    check("unknown node letter is rejected", run(b, {"src": "Z", "prev": "Z", "id": "Z-1", "p": "00"}) == [])
    b.loss_pct = 100.0
    check("100% loss delivers nothing", run(b, _frame(1, 1, 4, 506, 3, 0, 5)) == [])
    b.loss_pct = 0.0
    check("sf command changes the setting", "SF10" in cmd(b, "sf 10") and b.sf == 10)
    check("mute command works", "SOS" in cmd(b, "mute sos") and "SOS" in b.muted)
    check("airtime is tracked per node", b.airtime_ms["A"] > 0 and "A=" in (cmd(b, "stats") or ""))
    print("RESULT:", "all checks passed" if not failures else f"{failures} check(s) FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    args = parse_args()
    if args.selftest:
        sys.exit(selftest())
    if mqtt is None:
        print("Missing dependency. Run: python -m pip install -r requirements.txt")
        sys.exit(1)
    AtlasBridge(args).start()
