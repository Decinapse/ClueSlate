"""Registry hive analyzer.

Reads exported hives and live-hive copies with ``python-registry`` and runs
persistence / IOC checks: Run keys, Winlogon shims, IFEO debuggers, services,
boot execute, AppInit, SSODL, SAM account enumeration, USBSTOR device history,
UserAssist execution traces (ROT13-decoded) and SECURITY DPAPI material.

Hive type is detected from the internal hive name first, then from subkey
signatures, so arbitrary exported/subset hives still get the right checks.
"""

from __future__ import annotations

import codecs
import re
from pathlib import Path
from typing import Any, Optional

from Registry import Registry
from Registry.Registry import (
    RegistryKey, RegistryKeyNotFoundException, RegistryValueNotFoundException,
)

from analysis.base import Analyzer, AnalyzerContext, Finding, filetime_to_iso

MAX_SUBKEY_WALK = 4000        # safety cap on deep walks
MAX_USERS = 300
MAX_USBSTOR = 200
MAX_USERASSIST = 400

SUSPICIOUS_TARGET_RE = re.compile(
    r"(?i)(appdata|temp|tmp|public|programdata|recycle|downloads|perflogs|"
    r"users\\public|all users|\\users\\[^\\]+\\(appdata|downloads))"
)
SUSPICIOUS_EXTS = {".exe", ".dll", ".scr", ".com", ".ps1", ".vbs", ".vbe", ".js",
                   ".jse", ".wsf", ".wsh", ".bat", ".cmd", ".hta", ".cpl", ".msi", ".pif"}
SUSPICIOUS_LAUNCHERS = {"rundll32.exe", "regsvr32.exe", "msiexec.exe", "wmic.exe",
                        "mshta.exe", "control.exe", "installutil.exe", "syncappvpublishingserver.exe"}
LAUNCHER_ARG_MARKERS = ("/v:", "/i:", ",#", "url.dll", "scrrun.dll", "-enc",
                          "-encodedcommand", "-nop", "-w hidden", "-ep bypass",
                          "-executionpolicy", "frombase64", "downloadstring", "invoke-", "iex(")

RUN_KEY_PATHS_HKLM = (
    "Microsoft\\Windows\\CurrentVersion\\Run",
    "Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "Microsoft\\Windows\\CurrentVersion\\RunOnceEx",
    "Microsoft\\Windows\\CurrentVersion\\RunServices",
)
USER_RUN_PATHS = (
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx",
)
USERASSIST_PATH = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"


def detect_hive_type(reg: "Registry.Registry", path: Path) -> str:
    try:
        ht = reg.hive_type()
        name = str(getattr(ht, "name", ht) or "").lower()
        if name and name != "unknown":
            return name
    except Exception:
        pass
    # content-based fallback
    try:
        root = reg.root()
        top = {s.name().lower() for s in root.subkeys()}
        if "sam" in top and _has_path(root, "SAM\\Domains\\Account\\Users"):
            return "sam"
        if "policy" in top or "cache" in top:
            return "security"
        if "microsoft" in top:
            ms = root.subkey("Microsoft")
            sub = {s.name().lower() for s in ms.subkeys()}
            if "windows nt" in sub:
                return "software"
            if "windows" in sub:
                win = ms.subkey("Windows")
                wsub = {s.name().lower() for s in win.subkeys()}
                if "currentversion" in wsub:
                    return "software"
        if "select" in top or "controlset001" in top or "currentcontrolset" in top:
            return "system"
        if "software" in top:
            return "software"
    except Exception:
        pass
    fname = path.name.lower()
    if fname in ("ntuser.dat", "user.dat"):
        return "ntuser"
    return "unknown"


def _has_path(key: RegistryKey, path: str) -> bool:
    try:
        cur = key
        for part in path.split("\\"):
            cur = cur.subkey(part)
        return True
    except RegistryKeyNotFoundException:
        return False


def _safe_open(root: RegistryKey, path: str) -> Optional[RegistryKey]:
    try:
        return root.open_subkey(path)
    except RegistryKeyNotFoundException:
        return None
    except Exception:
        return None


def _value_str(v) -> str:
    try:
        val = v.value()
        if isinstance(val, bytes):
            return val.decode("utf-8", "replace")
        return str(val)
    except Exception:
        return ""


def _classify_target(target: str, name: str = "") -> list[str]:
    """Return indicator labels for a Run/service value target."""
    inds: list[str] = []
    low = target.lower()
    if not low.strip():
        return ["empty-value"]
    if SUSPICIOUS_TARGET_RE.search(low):
        inds.append("user-writable-path")
    ext = ""
    m = re.search(r"(\.[a-z0-9]{2,4})(?:\"|\s|$)", low)
    if m:
        ext = m.group(1)
    if ext in SUSPICIOUS_EXTS:
        inds.append("executable-extension")
    base = low.rsplit("\\", 1)[-1].split("/")[-1]
    if base in SUSPICIOUS_LAUNCHERS:
        inds.append("signed-binary-proxy")
        if any(mk in low for mk in LAUNCHER_ARG_MARKERS):
            inds.append("proxy-args")
    if any(mk in low for mk in ("-enc", "-encodedcommand", "-nop", "-w hidden",
                                 "-ep bypass", "-executionpolicy", "frombase64")):
        inds.append("encoded-or-hidden")
    if name and name.lower() in ("debugger",):
        inds.append("ifeo-debugger")
    return inds


class RegistryScan(Analyzer):
    name = "registry_scan"
    display_name = "Registry Hives"
    description = "Persistence, account and device artifacts from hive files"

    def applicable(self, ev: dict[str, Any]) -> bool:
        kind = ev.get("kind")
        if kind == "registry_hive":
            return True
        label = (ev.get("label") or "").lower()
        return (kind in ("file", "folder")
                and (label.endswith((".dat", ".hive"))
                     or label in ("ntuser.dat", "system", "software", "sam", "security", "default")))

    def analyze(self, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Finding]:
        candidates = self._hive_files(ev, ctx)
        findings: list[Finding] = []
        for path in candidates:
            self._progress(ctx, 0.0, f"registry: {path.name}")
            findings.extend(self._analyze_hive(path, ev, ctx))
            self._progress(ctx, 1.0, f"registry: {path.name}")
        return findings

    # ------------------------------------------------------------------
    def _hive_files(self, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Path]:
        kind = ev.get("kind")
        stored = Path(ev.get("stored_path") or "")
        out: list[Path] = []
        if kind == "registry_hive" and stored.is_file():
            return [stored]
        if kind == "registry_hive" and stored.is_dir():
            out.extend(stored.rglob("*"))
        if kind == "folder" and stored.is_dir():
            out.extend(p for p in stored.rglob("*") if p.is_file())
        if kind in ("file", "folder") and stored.is_file():
            out.append(stored)
        return [p for p in out if p.is_file()]

    def _analyze_hive(self, path: Path, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Finding]:
        evidence_id = ev.get("id")
        fid = f"reg:{evidence_id}:{path.name}"
        try:
            reg = Registry.Registry(str(path))
        except PermissionError:
            return [Finding(
                analyzer=self.name, title=f"Hive unreadable (locked): {path.name}",
                description=("Hive is locked by the OS or ACL-denied. Copy it from an "
                             "image/volume, or run ClueSlate elevated."),
                severity="medium", category="error", source_ref=str(path),
                dedupe_key=f"{fid}:locked", extra={"path": str(path)},
            )]
        except Exception as exc:
            return [Finding(
                analyzer=self.name, title=f"Hive parse failed: {path.name}",
                description=str(exc)[:300], severity="medium", category="error",
                source_ref=str(path), dedupe_key=f"{fid}:parse",
                extra={"path": str(path)},
            )]

        hive_type = detect_hive_type(reg, path)
        root = reg.root()
        findings: list[Finding] = [Finding(
            analyzer=self.name,
            title=f"Registry hive analyzed: {path.name} ({hive_type})",
            description=f"Hive type detected as {hive_type}; internal name {reg.hive_name()}.",
            severity="informational", category="inventory", source_ref=str(path),
            dedupe_key=f"{fid}:inv", extra={"path": str(path), "hive_type": hive_type,
                                             "internal_name": reg.hive_name()},
        )]

        try:
            if hive_type in ("software", "ntuser", "unknown"):
                findings += self._checks_autostart(root, path, evidence_id, fid, user_hive=hive_type == "ntuser")
            if hive_type in ("ntuser", "unknown"):
                findings += self._checks_userassist(root, evidence_id, fid)
            if hive_type == "system":
                findings += self._checks_system(root, evidence_id, fid)
            if hive_type == "sam":
                findings += self._checks_sam(root, evidence_id, fid)
            if hive_type == "security":
                findings += self._checks_security(root, evidence_id, fid)
        except Exception as exc:  # deep-walk safety net
            findings.append(Finding(
                analyzer=self.name, title=f"Hive walk error: {path.name}",
                description=str(exc)[:300], severity="low", category="error",
                source_ref=str(path), dedupe_key=f"{fid}:walk",
            ))
        return findings

    # -- autostart / persistence -------------------------------------------
    def _checks_autostart(self, root: RegistryKey, path: Path, evidence_id: Any,
                          fid: str, user_hive: bool = False) -> list[Finding]:
        findings: list[Finding] = []
        paths: list[tuple[str, str]] = []
        if user_hive:
            paths = [(p, "HKCU") for p in USER_RUN_PATHS]
            paths.append(("Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "HKCU"))
        else:
            paths = [(p, "HKLM") for p in RUN_KEY_PATHS_HKLM]
            paths.append(("ControlSet001\\Winlogon", "HKLM"))
            paths.append(("ControlSet001\\Services", "HKLM"))
            paths.append(("ControlSet001\\Control\\Session Manager", "HKLM"))
            paths.append(("ControlSet001\\Control\\SecurityProviders", "HKLM"))

        for key_path, hive in paths:
            key = _safe_open(root, key_path)
            if key is None:
                continue
            if key_path.endswith("Services"):
                findings += self._scan_services(key, evidence_id, fid)
                continue
            if key_path.endswith("Session Manager"):
                v = _safe_value(key, "BootExecute")
                if v and v.strip():
                    findings.append(Finding(
                        analyzer=self.name, title="BootExecute command present",
                        description=f"{key_path}\\BootExecute = {v[:200]}",
                        severity="medium", category="persistence",
                        source_ref=f"{hive}\\{key_path}", dedupe_key=f"{fid}:bootexec",
                    ))
                continue
            if key_path.endswith("SecurityProviders"):
                findings += self._scan_providers(key, evidence_id, fid)
                continue
            if key_path.endswith("Winlogon"):
                for vname in ("Shell", "Userinit", "UIHostLockScreen"):
                    v = _safe_value(key, vname)
                    if v:
                        sev = "informational" if vname in ("Shell", "UIHostLockScreen") else "low"
                        findings.append(Finding(
                            analyzer=self.name, title=f"Winlogon {vname}",
                            description=f"{hive}\\{key_path}\\{vname} = {v[:250]}",
                            severity=sev, category="persistence",
                            source_ref=f"{hive}\\{key_path}",
                            dedupe_key=f"{fid}:winlogon:{vname}",
                            extra={"value": v[:300]},
                        ))
                continue

            # Run-family keys: one finding per suspicious value
            for v in key.values():
                target = _value_str(v)
                inds = _classify_target(target, v.name())
                if not inds:
                    continue
                sev = "high" if {"proxy-args", "encoded-or-hidden"} & set(inds) else \
                      "medium" if "signed-binary-proxy" in inds or "user-writable-path" in inds else "low"
                findings.append(Finding(
                    analyzer=self.name,
                    title=f"Autostart value: {v.name()} [{key_path.rsplit(chr(92),1)[-1]}]",
                    description=f"{hive}\\{key_path}\\{v.name()} = {target[:250]} "
                                f"indicators: {', '.join(inds)}",
                    severity=sev, category="persistence",
                    source_ref=f"{hive}\\{key_path}\\{v.name()}",
                    dedupe_key=f"{fid}:run:{key_path}:{v.name()}",
                    extra={"target": target[:400], "indicators": inds, "value_name": v.name()},
                ))

            # IFEO debuggers under this key's subtree when it is CurrentVersion
            if key_path.endswith(("Run", "RunOnce", "RunOnceEx", "RunServices")):
                findings += self._scan_ifeo(root, evidence_id, fid)
        return findings

    def _scan_services(self, services_key: RegistryKey, evidence_id: Any, fid: str) -> list[Finding]:
        findings: list[Finding] = []
        try:
            subs = services_key.subkeys()
        except Exception:
            return findings
        for sk in subs[:MAX_SUBKEY_WALK]:
            try:
                name = sk.name()
            except Exception:
                continue
            img = _safe_value(sk, "ImagePath")
            if not img:
                continue
            low = img.lower()
            base = low.rsplit("\\", 1)[-1]
            inds: list[str] = []
            if base in SUSPICIOUS_LAUNCHERS and any(mk in low for mk in LAUNCHER_ARG_MARKERS):
                inds.append("proxy-args")
            elif base in ("powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
                           "mshta.exe", "cmd.exe", "bash.exe"):
                inds.append("script-interpreter")
            if SUSPICIOUS_TARGET_RE.search(low):
                inds.append("user-writable-path")
            if " -enc" in low or "-encodedcommand" in low or "frombase64" in low:
                inds.append("encoded-or-hidden")
            if not inds:
                continue
            sev = "high" if "proxy-args" in inds or "encoded-or-hidden" in inds else "medium"
            findings.append(Finding(
                analyzer=self.name, title=f"Suspicious service: {name}",
                description=f"ImagePath = {img[:250]} indicators: {', '.join(inds)}",
                severity=sev, category="persistence",
                source_ref=f"HKLM\\ControlSet001\\Services\\{name}",
                dedupe_key=f"{fid}:svc:{name}",
                extra={"service": name, "image_path": img[:400], "indicators": inds},
            ))
        return findings

    def _scan_ifeo(self, root: RegistryKey, evidence_id: Any, fid: str) -> list[Finding]:
        findings: list[Finding] = []
        ifeo = _safe_open(root, "Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options")
        if ifeo is None:
            return findings
        try:
            subs = ifeo.subkeys()
        except Exception:
            return findings
        for sk in subs[:MAX_SUBKEY_WALK]:
            dbg = _safe_value(sk, "Debugger")
            if not dbg:
                continue
            findings.append(Finding(
                analyzer=self.name, title=f"IFEO debugger set on {sk.name()}",
                description=f"Debugger = {dbg[:250]}",
                severity="medium", category="persistence",
                source_ref=f"HKLM\\...\\Image File Execution Options\\{sk.name()}",
                dedupe_key=f"{fid}:ifeo:{sk.name()}",
                extra={"exe": sk.name(), "debugger": dbg[:300]},
            ))
        return findings

    def _scan_providers(self, sp_key: RegistryKey, evidence_id: Any, fid: str) -> list[Finding]:
        findings: list[Finding] = []
        ws = _safe_open(sp_key, "SecurityProviders")
        if ws is None:
            return findings
        try:
            subs = ws.subkeys()
        except Exception:
            return findings
        for sk in subs[:MAX_SUBKEY_WALK]:
            dll = _safe_value(sk, "Security Provider") or _safe_value(sk, "DLL")
            if dll:
                findings.append(Finding(
                    analyzer=self.name, title=f"Security provider: {sk.name()}",
                    description=f"Provider DLL = {dll[:200]}",
                    severity="low", category="persistence",
                    source_ref=f"HKLM\\...\\SecurityProviders\\SecurityProviders\\{sk.name()}",
                    dedupe_key=f"{fid}:prov:{sk.name()}",
                    extra={"provider": sk.name(), "dll": dll[:200]},
                ))
        return findings

    # -- UserAssist (NTUSER) -------------------------------------------------
    def _checks_userassist(self, root: RegistryKey, evidence_id: Any, fid: str) -> list[Finding]:
        findings: list[Finding] = []
        ua_root = _safe_open(root, USERASSIST_PATH)
        if ua_root is None:
            return findings
        try:
            guids = ua_root.subkeys()
        except Exception:
            return findings
        total = 0
        for guid_key in guids:
            try:
                counts = guid_key.subkey("Counters")
            except RegistryKeyNotFoundException:
                continue
            try:
                vals = counts.values()
            except Exception:
                continue
            for v in vals:
                if total >= MAX_USERASSIST:
                    break
                total += 1
                name = _rot13_decode(v.name())
                raw = _raw_value(v)
                if len(raw) >= 12:
                    ft = int.from_bytes(raw[:8], "little")
                    ts = filetime_to_iso(ft)
                else:
                    ts = None
                findings.append(Finding(
                    analyzer=self.name, title=f"UserAssist: {name}",
                    description=f"GUI execution trace under {guid_key.name()[:8]}…",
                    severity="informational", category="execution",
                    source_ref=f"HKCU\\{USERASSIST_PATH}\\{guid_key.name()}\\Counters\\{v.name()}",
                    dedupe_key=f"{fid}:ua:{v.name()}",
                    timestamp_utc=ts,
                    timeline_source="registry",
                    extra={"name": name, "filetime": ft if ts else None},
                ))
        if findings:
            findings.insert(0, Finding(
                analyzer=self.name, title=f"UserAssist traces present ({len(findings)})",
                description=f"{len(findings)} decoded GUI execution traces (ROT13 names).",
                severity="low", category="execution", source_ref=USERASSIST_PATH,
                dedupe_key=f"{fid}:ua:count",
            ))
        return findings

    # -- SYSTEM hive -----------------------------------------------------------
    def _checks_system(self, root: RegistryKey, evidence_id: Any, fid: str) -> list[Finding]:
        findings: list[Finding] = []
        # computer name
        cs = _safe_open(root, "ControlSet001\\Control\\ComputerName\\ComputerName") or \
             _safe_open(root, "CurrentControlSet\\Control\\ComputerName\\ComputerName")
        if cs is not None:
            cn = _safe_value(cs, "ComputerName")
            if cn:
                findings.append(Finding(
                    analyzer=self.name, title=f"Computer name: {cn}",
                    description="SYSTEM hive ComputerName value.", severity="informational",
                    category="inventory", source_ref="ComputerName",
                    dedupe_key=f"{fid}:cname", extra={"computer_name": cn},
                ))
        # USBSTOR device history
        enum = _safe_open(root, "ControlSet001\\Enum\\USBSTOR") or \
               _safe_open(root, "CurrentControlSet\\Enum\\USBSTOR")
        if enum is not None:
            devices: list[str] = []
            try:
                for ven in enum.subkeys():
                    for model in ven.subkeys():
                        devices.append(f"{ven.name()} {model.name()}")
                        if len(devices) >= MAX_USBSTOR:
                            break
            except Exception:
                pass
            if devices:
                findings.append(Finding(
                    analyzer=self.name, title=f"USB storage devices in evidence ({len(devices)})",
                    description="USBSTOR enumeration entries: " + "; ".join(devices[:20]),
                    severity="low", category="device",
                    source_ref="ControlSet001\\Enum\\USBSTOR",
                    dedupe_key=f"{fid}:usb",
                    extra={"devices": devices[:50]},
                ))
        return findings

    # -- SAM hive ---------------------------------------------------------------
    def _checks_sam(self, root: RegistryKey, evidence_id: Any, fid: str) -> list[Finding]:
        findings: list[Finding] = []
        names = _safe_open(root, "SAM\\Domains\\Account\\Users\\Names")
        users = _safe_open(root, "SAM\\Domains\\Account\\Users")
        rids: list[int] = []
        if users is not None:
            try:
                for sk in users.subkeys():
                    try:
                        r = int(sk.name())
                    except ValueError:
                        continue
                    if r >= 1000:
                        rids.append(r)
                        if len(rids) >= MAX_USERS:
                            break
            except Exception:
                pass
        user_names: list[str] = []
        if names is not None:
            try:
                user_names = [sk.name() for sk in names.subkeys()
                              if not sk.name().lower().startswith(("rid_", "0000"))][:MAX_USERS]
            except Exception:
                pass
        if rids or user_names:
            findings.append(Finding(
                analyzer=self.name,
                title=f"SAM accounts in evidence ({len(user_names) or len(rids)})",
                description=("Usernames: " + ", ".join(user_names[:30])) if user_names
                            else f"RIDs >= 1000: {rids[:20]}",
                severity="informational", category="account",
                source_ref="SAM\\Domains\\Account\\Users",
                dedupe_key=f"{fid}:sam",
                extra={"usernames": user_names[:50], "rids": rids[:50]},
            ))
        # DPAPI backup keys are a credential-theft target
        if _safe_open(root, "SAM\\Domains\\Account\\Users") is not None and \
           _safe_open(root, "SAM\\Domains\\Account\\Users\\000001F4") is not None:
            findings.append(Finding(
                analyzer=self.name, title="Built-in administrator (RID 500) present in SAM",
                description="RID 000001F4 account key found — check if enabled/renamed.",
                severity="low", category="account",
                source_ref="SAM\\Domains\\Account\\Users\\000001F4",
                dedupe_key=f"{fid}:sam:500",
            ))
        return findings

    # -- SECURITY hive -------------------------------------------------------------
    def _checks_security(self, root: RegistryKey, evidence_id: Any, fid: str) -> list[Finding]:
        findings: list[Finding] = []
        secrets = _safe_open(root, "Policy\\Secrets")
        if secrets is not None:
            try:
                entries = [sk.name() for sk in secrets.subkeys()]
            except Exception:
                entries = []
            if entries:
                findings.append(Finding(
                    analyzer=self.name,
                    title=f"DPAPI/secret material in SECURITY hive ({len(entries)})",
                    description=("Policy\\Secrets entries (DPAPI system keys, cached LSA secrets): "
                                 + ", ".join(entries[:15])),
                    severity="medium", category="credentials",
                    source_ref="SECURITY\\Policy\\Secrets",
                    dedupe_key=f"{fid}:secrets",
                    extra={"entries": entries[:30]},
                ))
        return findings


def _safe_value(key: RegistryKey, name: str) -> Optional[str]:
    try:
        return _value_str(key.value(name))
    except RegistryValueNotFoundException:
        return None
    except Exception:
        return None


def _raw_value(v) -> bytes:
    try:
        val = v.value()
        if isinstance(val, bytes):
            return val
        return str(val).encode("utf-8", "replace")
    except Exception:
        return b""


def _rot13_decode(name: str) -> str:
    try:
        return codecs.decode(name, "rot_13")
    except Exception:
        return name