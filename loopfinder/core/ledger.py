"""Campus Switch-Port <-> Building/Office/Wall-Jack Ledger Manager.

Normalizes multi-vendor port names (e.g. GigabitEthernet0/0/14, GE0/0/14, Gi0/0/14)
so SNMP, LLDP, Console and Syslog outputs automatically map to exact school rooms & wall jacks.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import threading
from typing import Dict, List, Optional

from loopfinder.core.paths import atomic_write_text, default_data_file, resource_path


_PORT_PREFIX_RE = re.compile(
    r"^(ten-?gigabitethernet|tengigabitethernet|xgigabitethernet|xge|ten|te|"
    r"gigabitethernet|gigabit|gig|ge|gi|"
    r"fastethernet|fas|fa|fe|"
    r"ethernet|eth|"
    r"25ge|40ge|100ge|port-channel|port|po|eth-trunk|bridge-aggregation|bagg)\s*",
    re.IGNORECASE,
)


def has_port_type_prefix(port: str) -> bool:
    return bool(port and _PORT_PREFIX_RE.match(port.strip()))


def normalize_port_name(port: str) -> str:
    """Normalize port names across Huawei/H3C/Ruijie/Cisco/TP-Link for exact logical matching."""
    if not port:
        return ""
    p = re.sub(r"\s+", "", port.strip())
    m = _PORT_PREFIX_RE.match(p)
    if not m:
        return p.lower()
    prefix = m.group(1).lower()
    rest = p[m.end() :].strip()
    if prefix in ("gigabitethernet", "gigabit", "gig", "ge", "gi"):
        canon = "ge"
    elif prefix in ("ten-gigabitethernet", "tengigabitethernet", "xgigabitethernet", "xge", "ten", "te"):
        canon = "xge"
    elif prefix in ("fastethernet", "fas", "fa", "fe"):
        canon = "fe"
    elif prefix in ("ethernet", "eth"):
        canon = "eth"
    elif prefix in ("port-channel", "po", "eth-trunk", "bridge-aggregation", "bagg"):
        canon = "lag"
    else:
        canon = prefix
    return f"{canon}{rest}".lower()


class PortLedger:
    """Thread-safe persistent CSV/JSON ledger mapping (switch_ip, port) to campus physical location."""

    def __init__(self, storage_path: Optional[str] = None) -> None:
        self._lock = threading.RLock()
        self.sample_csv = resource_path("loopfinder", "data", "sample_ledger.csv")
        self.storage_path = storage_path or default_data_file("campus_ledger.json")
        self.entries: List[Dict[str, str]] = []
        self._index: Dict[str, Dict[str, str]] = {}
        self.load()

    def _rebuild_index(self) -> None:
        new_index: Dict[str, Dict[str, str]] = {}
        for item in self.entries:
            sw = (item.get("switch_ip") or "").strip()
            raw_port = (item.get("port") or "").strip()
            port = normalize_port_name(raw_port)
            if sw and port:
                new_index[f"{sw}|{port}"] = item
            # Only index bare numeric slot/port when the ledger entry omitted an interface type prefix (e.g. "1/0/14"),
            # so XGE0/0/1 is never mis-attributed to GE0/0/1's classroom.
            if sw and raw_port and not has_port_type_prefix(raw_port):
                num_m = re.search(r"^(\d+(?:/\d+){1,3})$", raw_port)
                if num_m:
                    new_index.setdefault(f"{sw}|num:{num_m.group(1)}", item)
            elif sw and raw_port:
                num_m = re.search(r"(\d+/\d+(?:/\d+)?)$", raw_port)
                if num_m:
                    new_index.setdefault(f"{sw}|untyped:{num_m.group(1)}", item)
        self._index = new_index

    def load(self) -> None:
        with self._lock:
            if os.path.isfile(self.storage_path):
                try:
                    with open(self.storage_path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    if isinstance(data, list):
                        self.entries = data
                        self._rebuild_index()
                        return
                except Exception:
                    pass
            # Start clean on first launch so fake sample rows don't pollute the user's real ledger
            self.entries = []
            self._rebuild_index()

    def load_sample(self, persist: bool = True) -> int:
        """Explicitly load bundled sample CSV rows when user asks for demo/template entries."""
        if os.path.isfile(self.sample_csv):
            with open(self.sample_csv, "r", encoding="utf-8") as f:
                return self.import_csv_text(f.read(), replace=False, persist=persist)
        return 0

    def save(self) -> None:
        with self._lock:
            payload = json.dumps(self.entries, ensure_ascii=False, indent=2)
            atomic_write_text(self.storage_path, payload)

    def list_entries(self) -> List[Dict[str, str]]:
        with self._lock:
            return [dict(e) for e in self.entries]

    def upsert(self, entry: Dict[str, str]) -> List[Dict[str, str]]:
        with self._lock:
            sw = (entry.get("switch_ip") or "").strip()
            port = (entry.get("port") or "").strip()
            if not sw or not port:
                raise ValueError("交换机 IP 和端口名不能为空")
            clean = {
                "switch_ip": sw,
                "port": port,
                "building": (entry.get("building") or "").strip(),
                "room": (entry.get("room") or "").strip(),
                "wall_jack": (entry.get("wall_jack") or "").strip(),
                "note": (entry.get("note") or "").strip(),
            }
            norm_key = f"{sw}|{normalize_port_name(port)}"
            replaced = False
            for i, existing in enumerate(self.entries):
                if f"{existing.get('switch_ip','').strip()}|{normalize_port_name(existing.get('port',''))}" == norm_key:
                    self.entries[i] = clean
                    replaced = True
                    break
            if not replaced:
                self.entries.append(clean)
            self._rebuild_index()
            self.save()
            return self.list_entries()

    def delete(self, switch_ip: str, port: str) -> List[Dict[str, str]]:
        with self._lock:
            norm_key = f"{switch_ip.strip()}|{normalize_port_name(port)}"
            self.entries = [
                e
                for e in self.entries
                if f"{e.get('switch_ip','').strip()}|{normalize_port_name(e.get('port',''))}" != norm_key
            ]
            self._rebuild_index()
            self.save()
            return self.list_entries()

    def import_csv_text(self, csv_text: str, replace: bool = False, persist: bool = True) -> int:
        reader = csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff")))
        imported: List[Dict[str, str]] = []
        for row in reader:
            sw = (row.get("switch_ip") or row.get("交换机IP") or "").strip()
            port = (row.get("port") or row.get("端口") or "").strip()
            if not sw or not port:
                continue
            imported.append({
                "switch_ip": sw,
                "port": port,
                "building": (row.get("building") or row.get("楼栋") or "").strip(),
                "room": (row.get("room") or row.get("教研室") or row.get("房间") or "").strip(),
                "wall_jack": (row.get("wall_jack") or row.get("面板编号") or "").strip(),
                "note": (row.get("note") or row.get("备注") or "").strip(),
            })
        with self._lock:
            if replace:
                self.entries = imported
            else:
                existing_map = {
                    f"{e['switch_ip']}|{normalize_port_name(e['port'])}": e for e in self.entries
                }
                for item in imported:
                    existing_map[f"{item['switch_ip']}|{normalize_port_name(item['port'])}"] = item
                self.entries = list(existing_map.values())
            self._rebuild_index()
            if persist:
                self.save()
            return len(imported)

    def export_csv_text(self) -> str:
        with self._lock:
            snapshot = list(self.entries)
        buf = io.StringIO()
        writer = csv.DictWriter(
            buf,
            fieldnames=["switch_ip", "port", "building", "room", "wall_jack", "note"],
        )
        writer.writeheader()
        for row in snapshot:
            writer.writerow(row)
        return buf.getvalue()

    def lookup(self, switch_ip: str, port_name: str) -> Optional[Dict[str, str]]:
        if not switch_ip or not port_name:
            return None
        sw = switch_ip.strip()
        raw_q = port_name.strip()
        norm = normalize_port_name(raw_q)
        idx_ref = self._index
        hit = idx_ref.get(f"{sw}|{norm}")
        if hit:
            return hit
        num_m = re.search(r"(\d+/\d+(?:/\d+)?)$", raw_q)
        if num_m:
            # 1) Ledger entry had no type prefix (e.g. "0/0/14") -> allow typed query GE0/0/14 to match it
            hit_num = idx_ref.get(f"{sw}|num:{num_m.group(1)}")
            if hit_num:
                return hit_num
            # 2) Query itself has no type prefix (e.g. user searched "0/0/14") -> allow matching typed ledger entry
            if not has_port_type_prefix(raw_q):
                return idx_ref.get(f"{sw}|untyped:{num_m.group(1)}")
        return None

    def format_location(self, switch_ip: str, port_name: str) -> str:
        hit = self.lookup(switch_ip, port_name)
        if not hit:
            return ""
        parts = [p for p in (hit.get("building"), hit.get("room"), hit.get("wall_jack")) if p]
        return " · ".join(parts)
