"""Analizador estático local de archivos APK usando Android SDK Build-Tools + Python puro."""

from __future__ import annotations

import hashlib
import os
import re
import struct
import subprocess
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from html import escape as xml_escape
from pathlib import Path
from typing import Any

from permissions_es import describe_permission, sdk_label

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import pkcs7
except Exception:  # pragma: no cover
    x509 = None
    pkcs7 = None

try:
    from PIL import Image
    import io
except Exception:  # pragma: no cover
    Image = None
    io = None


# ---------------------------------------------------------------------------
# Descubrimiento de herramientas Android SDK
# ---------------------------------------------------------------------------

def find_sdk_root() -> Path | None:
    candidates = [
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk"),
        os.path.join(os.path.expanduser("~"), "AppData", "Local", "Android", "Sdk"),
    ]
    for c in candidates:
        if c and Path(c).is_dir():
            return Path(c)
    return None


def _version_sort_key(name: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", name)]
    return tuple(nums) if nums else (0,)


def discover_tools() -> dict[str, str | None]:
    sdk = find_sdk_root()
    tools: dict[str, str | None] = {
        "sdk_root": str(sdk) if sdk else None,
        "build_tools_version": None,
        "aapt2": None,
        "aapt": None,
        "apksigner": None,
        "dexdump": None,
        "adb": None,
        "emulator": None,
        "android_cli": None,
    }

    if sdk:
        bt_dir = sdk / "build-tools"
        if bt_dir.is_dir():
            versions = sorted(
                [p for p in bt_dir.iterdir() if p.is_dir()],
                key=lambda p: _version_sort_key(p.name),
                reverse=True,
            )
            for v in versions:
                if (v / "aapt2.exe").exists() or (v / "aapt2").exists():
                    tools["build_tools_version"] = v.name
                    for key, names in {
                        "aapt2": ("aapt2.exe", "aapt2"),
                        "aapt": ("aapt.exe", "aapt"),
                        "apksigner": ("apksigner.bat", "apksigner"),
                        "dexdump": ("dexdump.exe", "dexdump"),
                    }.items():
                        for n in names:
                            cand = v / n
                            if cand.exists():
                                tools[key] = str(cand)
                                break
                    break

        pt_adb = sdk / "platform-tools" / "adb.exe"
        if pt_adb.exists():
            tools["adb"] = str(pt_adb)
        emu = sdk / "emulator" / "emulator.exe"
        if emu.exists():
            tools["emulator"] = str(emu)

    cli_cand = Path(os.environ.get("LOCALAPPDATA", "")) / "AndroidCLI" / "android.exe"
    if cli_cand.exists():
        tools["android_cli"] = str(cli_cand)
    else:
        for exe, key in [("android", "android_cli"), ("adb", "adb"), ("aapt2", "aapt2")]:
            if not tools[key]:
                import shutil
                found = shutil.which(exe)
                if found:
                    tools[key] = found
    return tools


def run_cmd(args: list[str], timeout: int = 30) -> tuple[int, str, str]:
    creationflags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=creationflags,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except subprocess.TimeoutExpired:
        return 124, "", f"Timeout ({timeout}s) ejecutando: {' '.join(args)}"


# ---------------------------------------------------------------------------
# Utilidades de archivo y hashes
# ---------------------------------------------------------------------------

def compute_hashes(path: Path) -> dict[str, str]:
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)
    return {
        "sha256": sha256.hexdigest(),
        "sha1": sha1.hexdigest(),
        "md5": md5.hexdigest(),
    }


def categorize_entry(name: str) -> str:
    lower = name.lower()
    if re.fullmatch(r"classes\d*\.dex", lower):
        return "DEX"
    if lower.startswith("lib/") and lower.endswith(".so"):
        return "Nativo"
    if lower.startswith("res/") or lower == "resources.arsc":
        return "Recursos"
    if lower.startswith("assets/"):
        return "Assets"
    if lower.startswith("meta-inf/"):
        return "META-INF"
    if lower == "androidmanifest.xml":
        return "Manifiesto"
    if lower.endswith((".kotlin_module", ".kotlin_builtins", ".version", ".properties")):
        return "Metadatos"
    return "Otros"


# ---------------------------------------------------------------------------
# Parseo de ELF para verificar alineación de página de 16 KB (Android 15+)
# ---------------------------------------------------------------------------

def inspect_elf_alignment(data: bytes) -> dict[str, Any]:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return {"is_elf": False}
    ei_class = data[4]  # 1 = 32-bit, 2 = 64-bit
    ei_data = data[5]   # 1 = LE, 2 = BE
    endian = "<" if ei_data == 1 else ">"
    try:
        if ei_class == 2:  # ELF64
            e_phoff = struct.unpack_from(f"{endian}Q", data, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", data, 54)
            load_aligns: list[int] = []
            for i in range(e_phnum):
                off = e_phoff + i * e_phentsize
                if off + 56 > len(data):
                    break
                p_type = struct.unpack_from(f"{endian}I", data, off)[0]
                if p_type == 1:  # PT_LOAD
                    p_align = struct.unpack_from(f"{endian}Q", data, off + 48)[0]
                    load_aligns.append(p_align)
            min_align = min(load_aligns) if load_aligns else 0
            return {
                "is_elf": True,
                "bits": 64,
                "min_load_align": min_align,
                "aligned_16kb": min_align >= 16384 if min_align else None,
            }
        elif ei_class == 1:  # ELF32
            e_phoff = struct.unpack_from(f"{endian}I", data, 28)[0]
            e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", data, 42)
            load_aligns = []
            for i in range(e_phnum):
                off = e_phoff + i * e_phentsize
                if off + 32 > len(data):
                    break
                p_type = struct.unpack_from(f"{endian}I", data, off)[0]
                if p_type == 1:
                    p_align = struct.unpack_from(f"{endian}I", data, off + 28)[0]
                    load_aligns.append(p_align)
            min_align = min(load_aligns) if load_aligns else 0
            return {
                "is_elf": True,
                "bits": 32,
                "min_load_align": min_align,
                "aligned_16kb": min_align >= 16384 if min_align else None,
            }
    except Exception:
        return {"is_elf": True, "error": "header truncado"}
    return {"is_elf": False}


# ---------------------------------------------------------------------------
# Parseo directo en Python puro de encabezados y clases DEX
# ---------------------------------------------------------------------------

def _read_uleb128(buf: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    pos = offset
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, pos


def _read_dex_string(buf: bytes, str_ids_off: int, str_idx: int) -> str:
    data_off = struct.unpack_from("<I", buf, str_ids_off + str_idx * 4)[0]
    if data_off >= len(buf):
        return ""
    _, pos = _read_uleb128(buf, data_off)
    end = buf.find(b"\x00", pos)
    if end == -1:
        end = min(len(buf), pos + 512)
    return buf[pos:end].decode("utf-8", errors="replace")


def parse_dex(name: str, data: bytes) -> dict[str, Any]:
    if len(data) < 112 or data[:4] != b"dex\n":
        return {"name": name, "size": len(data), "valid": False}
    version = data[4:7].decode("ascii", errors="replace")
    (
        file_size,
        header_size,
        endian_tag,
        link_size,
        link_off,
        map_off,
        string_ids_size,
        string_ids_off,
        type_ids_size,
        type_ids_off,
        proto_ids_size,
        proto_ids_off,
        field_ids_size,
        field_ids_off,
        method_ids_size,
        method_ids_off,
        class_defs_size,
        class_defs_off,
        data_size,
        data_off,
    ) = struct.unpack_from("<20I", data, 32)

    classes: list[str] = []
    # Leer nombres de clases (formato Lpkg/sub/Class;)
    max_read = min(class_defs_size, 25000)
    for i in range(max_read):
        off = class_defs_off + i * 32
        if off + 4 > len(data):
            break
        class_idx = struct.unpack_from("<I", data, off)[0]
        if class_idx >= type_ids_size:
            continue
        desc_idx = struct.unpack_from("<I", data, type_ids_off + class_idx * 4)[0]
        if desc_idx >= string_ids_size:
            continue
        desc = _read_dex_string(data, string_ids_off, desc_idx)
        if desc.startswith("L") and desc.endswith(";"):
            classes.append(desc[1:-1].replace("/", "."))
        else:
            classes.append(desc)

    return {
        "name": name,
        "size": len(data),
        "valid": True,
        "version": version,
        "strings": string_ids_size,
        "types": type_ids_size,
        "protos": proto_ids_size,
        "fields": field_ids_size,
        "methods": method_ids_size,
        "classes_count": class_defs_size,
        "method_limit_pct": round((method_ids_size / 65536) * 100, 1),
        "_classes": classes,
    }


# ---------------------------------------------------------------------------
# Parseo de árbol XML de aapt2 -> estructura de nodos y XML legible
# ---------------------------------------------------------------------------

def _clean_aapt_value(raw_val: str) -> str:
    m = re.search(r'\(Raw:\s*"((?:\\.|[^"\\])*)"\)', raw_val)
    if m:
        return m.group(1)
    v = raw_val.strip()
    if v.startswith('"') and v.endswith('"'):
        return v[1:-1]
    if v.startswith("(type 0x12)"):
        return "true" if v.endswith("0xffffffff") else "false"
    if v.startswith("(type 0x10)"):
        hx = v.split(")", 1)[1].strip()
        try:
            return str(int(hx, 16))
        except ValueError:
            return hx
    if v.startswith("(type 0x11)"):
        return v.split(")", 1)[1].strip()
    if v.startswith("@"):
        return v
    return v


def parse_xmltree(text: str) -> dict[str, Any]:
    """Convierte `aapt2 dump xmltree` en un árbol dict {tag, attrs, children}."""
    ns_map: dict[str, str] = {}
    root: dict[str, Any] = {"tag": "__root__", "attrs": {}, "children": []}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, root)]

    for line in text.splitlines():
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()

        if stripped.startswith("N: "):
            m = re.match(r"N:\s*([^=]+)=([^\s]+)", stripped)
            if m:
                prefix, uri = m.group(1).strip(), m.group(2).strip()
                ns_map[uri] = prefix
            continue

        if stripped.startswith("E: "):
            m = re.match(r"E:\s*([^\s(]+)", stripped)
            if not m:
                continue
            tag = m.group(1)
            node: dict[str, Any] = {"tag": tag, "attrs": {}, "children": []}
            while stack and stack[-1][0] >= indent:
                stack.pop()
            stack[-1][1]["children"].append(node)
            stack.append((indent, node))
            continue

        if stripped.startswith("A: ") and len(stack) > 1:
            body = stripped[3:]
            if "=" not in body:
                continue
            key_part, val_part = body.split("=", 1)
            # Limpiar resource id (0x01010003)
            key_clean = re.sub(r"\(0x[0-9a-fA-F]+\)", "", key_part).strip()
            for uri, prefix in ns_map.items():
                if key_clean.startswith(uri + ":"):
                    key_clean = f"{prefix}:{key_clean[len(uri) + 1:]}"
                    break
            stack[-1][1]["attrs"][key_clean] = _clean_aapt_value(val_part)

    actual_root = root["children"][0] if root["children"] else {"tag": "manifest", "attrs": {}, "children": []}
    return {"namespaces": ns_map, "root": actual_root}


def node_to_xml(node: dict[str, Any], namespaces: dict[str, str] | None = None, level: int = 0) -> str:
    pad = "  " * level
    tag = node["tag"]
    attrs: dict[str, str] = dict(node.get("attrs", {}))
    parts = [f"<{tag}"]
    if level == 0 and namespaces:
        for uri, prefix in namespaces.items():
            parts.append(f'xmlns:{prefix}="{xml_escape(uri)}"')
    for k, v in attrs.items():
        parts.append(f'{k}="{xml_escape(str(v))}"')

    children = node.get("children", [])
    if not children:
        return f"{pad}{' '.join(parts)} />"

    # Formato compacto cuando hay pocos atributos
    if len(parts) <= 3:
        open_tag = f"{pad}{' '.join(parts)}>"
    else:
        open_lines = [f"{pad}{parts[0]}"]
        for p in parts[1:]:
            open_lines.append(f"{pad}    {p}")
        open_lines[-1] += ">"
        open_tag = "\n".join(open_lines)

    child_xml = "\n".join(node_to_xml(c, level=level + 1) for c in children)
    return f"{open_tag}\n{child_xml}\n{pad}</{tag}>"


# ---------------------------------------------------------------------------
# Parseo de badging, componentes y firma
# ---------------------------------------------------------------------------

def parse_badging(text: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "package_name": "",
        "version_code": "",
        "version_name": "",
        "compile_sdk": "",
        "compile_sdk_codename": "",
        "min_sdk": "",
        "target_sdk": "",
        "app_label": "",
        "app_icon_path": "",
        "icons_by_density": {},
        "labels_by_locale": {},
        "launchable_activity": "",
        "permissions": [],
        "features": [],
        "features_not_required": [],
        "supports_screens": [],
        "locales": [],
        "densities": [],
        "native_code": [],
    }
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            for key, field in [
                ("name", "package_name"),
                ("versionCode", "version_code"),
                ("versionName", "version_name"),
                ("compileSdkVersion", "compile_sdk"),
                ("compileSdkVersionCodename", "compile_sdk_codename"),
            ]:
                m = re.search(rf"{key}='([^']*)'", line)
                if m:
                    info[field] = m.group(1)
        elif line.startswith("sdkVersion:") or line.startswith("minSdkVersion:"):
            m = re.search(r"'([^']*)'", line)
            if m:
                info["min_sdk"] = m.group(1)
        elif line.startswith("targetSdkVersion:"):
            m = re.search(r"'([^']*)'", line)
            if m:
                info["target_sdk"] = m.group(1)
        elif line.startswith("application-label:"):
            m = re.search(r"'([^']*)'", line)
            if m:
                info["app_label"] = m.group(1)
        elif line.startswith("application-label-"):
            m = re.match(r"application-label-([^:]+):'(.*)'$", line)
            if m:
                info["labels_by_locale"][m.group(1)] = m.group(2)
        elif line.startswith("application-icon-"):
            m = re.match(r"application-icon-(\d+):'([^']*)'", line)
            if m:
                info["icons_by_density"][m.group(1)] = m.group(2)
        elif line.startswith("application:"):
            ml = re.search(r"label='([^']*)'", line)
            mi = re.search(r"icon='([^']*)'", line)
            if ml and not info["app_label"]:
                info["app_label"] = ml.group(1)
            if mi:
                info["app_icon_path"] = mi.group(1)
        elif line.startswith("launchable-activity:"):
            m = re.search(r"name='([^']*)'", line)
            if m and not info["launchable_activity"]:
                info["launchable_activity"] = m.group(1)
        elif line.startswith("uses-permission:") or line.startswith("uses-permission-sdk-23:"):
            m = re.search(r"name='([^']*)'", line)
            if m:
                info["permissions"].append(m.group(1))
        elif line.startswith("uses-feature-not-required:"):
            m = re.search(r"name='([^']*)'", line)
            if m:
                info["features_not_required"].append(m.group(1))
        elif line.startswith("uses-feature:"):
            m = re.search(r"name='([^']*)'", line)
            if m:
                info["features"].append(m.group(1))
        elif line.startswith("supports-screens:"):
            info["supports_screens"] = re.findall(r"'([^']*)'", line)
        elif line.startswith("locales:"):
            info["locales"] = re.findall(r"'([^']*)'", line)
        elif line.startswith("densities:"):
            info["densities"] = re.findall(r"'([^']*)'", line)
        elif line.startswith("native-code:"):
            info["native_code"] = re.findall(r"'([^']*)'", line)

    if not info["app_icon_path"] and info["icons_by_density"]:
        # Elegir la densidad más alta
        best_d = max(info["icons_by_density"].keys(), key=lambda d: int(d) if int(d) < 60000 else 0)
        info["app_icon_path"] = info["icons_by_density"][best_d]
    return info


def extract_manifest_details(tree: dict[str, Any]) -> dict[str, Any]:
    root = tree["root"]
    app_node = next((c for c in root.get("children", []) if c["tag"] == "application"), None)
    app_attrs = app_node["attrs"] if app_node else {}

    def as_bool(val: Any) -> bool | None:
        if val is None or val == "":
            return None
        s = str(val).lower()
        if s in ("true", "1", "-1"):
            return True
        if s in ("false", "0"):
            return False
        return None

    def parse_intent_filters(node: dict[str, Any]) -> list[dict[str, Any]]:
        filters = []
        for child in node.get("children", []):
            if child["tag"] != "intent-filter":
                continue
            actions = []
            categories = []
            data_entries = []
            for sub in child.get("children", []):
                if sub["tag"] == "action":
                    n = sub["attrs"].get("android:name", "")
                    if n:
                        actions.append(n)
                elif sub["tag"] == "category":
                    n = sub["attrs"].get("android:name", "")
                    if n:
                        categories.append(n)
                elif sub["tag"] == "data":
                    data_entries.append(dict(sub["attrs"]))
            filters.append({"actions": actions, "categories": categories, "data": data_entries})
        return filters

    components: dict[str, list[dict[str, Any]]] = {
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
    }
    tag_map = {
        "activity": "activities",
        "activity-alias": "activities",
        "service": "services",
        "receiver": "receivers",
        "provider": "providers",
    }
    meta_data: list[dict[str, str]] = []
    uses_libraries: list[dict[str, str]] = []
    if app_node:
        for child in app_node.get("children", []):
            tag = child["tag"]
            attrs = child["attrs"]
            if tag in tag_map:
                filters = parse_intent_filters(child)
                exp_attr = as_bool(attrs.get("android:exported"))
                if exp_attr is True:
                    exported_state = "true"
                elif exp_attr is False:
                    exported_state = "false"
                else:
                    exported_state = "implícito (con intent-filter)" if filters else "false"
                components[tag_map[tag]].append({
                    "name": attrs.get("android:name", ""),
                    "type": tag,
                    "exported": exported_state,
                    "exported_bool": exp_attr if exp_attr is not None else bool(filters),
                    "permission": attrs.get("android:permission", ""),
                    "enabled": attrs.get("android:enabled", "true"),
                    "foreground_service_type": attrs.get("android:foregroundServiceType", ""),
                    "authorities": attrs.get("android:authorities", ""),
                    "launch_mode": attrs.get("android:launchMode", ""),
                    "intent_filters": filters,
                    "is_launcher": any(
                        "android.intent.action.MAIN" in f["actions"]
                        and "android.intent.category.LAUNCHER" in f["categories"]
                        for f in filters
                    ),
                })
            elif tag == "meta-data":
                meta_data.append({
                    "name": attrs.get("android:name", ""),
                    "value": attrs.get("android:value") or attrs.get("android:resource", ""),
                })
            elif tag == "uses-library":
                uses_libraries.append({
                    "name": attrs.get("android:name", ""),
                    "required": attrs.get("android:required", "true"),
                })

    custom_permissions = []
    queries = {"packages": [], "intents": []}
    for child in root.get("children", []):
        if child["tag"] == "permission":
            custom_permissions.append({
                "name": child["attrs"].get("android:name", ""),
                "protection_level": child["attrs"].get("android:protectionLevel", "normal"),
            })
        elif child["tag"] == "queries":
            for q in child.get("children", []):
                if q["tag"] == "package":
                    queries["packages"].append(q["attrs"].get("android:name", ""))
                elif q["tag"] == "intent":
                    acts = [s["attrs"].get("android:name", "") for s in q.get("children", []) if s["tag"] == "action"]
                    queries["intents"].append(", ".join(a for a in acts if a) or "(intent)")

    flags = {
        "debuggable": as_bool(app_attrs.get("android:debuggable")) or False,
        "allow_backup": as_bool(app_attrs.get("android:allowBackup")),
        "uses_cleartext_traffic": as_bool(app_attrs.get("android:usesCleartextTraffic")),
        "test_only": as_bool(app_attrs.get("android:testOnly")) or False,
        "extract_native_libs": as_bool(app_attrs.get("android:extractNativeLibs")),
        "supports_rtl": as_bool(app_attrs.get("android:supportsRtl")),
        "network_security_config": app_attrs.get("android:networkSecurityConfig", ""),
        "app_name_class": app_attrs.get("android:name", ""),
        "data_extraction_rules": app_attrs.get("android:dataExtractionRules", ""),
        "full_backup_content": app_attrs.get("android:fullBackupContent", ""),
    }

    return {
        "flags": flags,
        "components": components,
        "custom_permissions": custom_permissions,
        "meta_data": meta_data,
        "uses_libraries": uses_libraries,
        "queries": queries,
    }


def parse_apksigner(apk_path: Path, tools: dict[str, str | None], zf: zipfile.ZipFile) -> dict[str, Any]:
    result: dict[str, Any] = {
        "available": bool(tools.get("apksigner")),
        "verified": False,
        "schemes": {"v1": False, "v2": False, "v3": False, "v3.1": False, "v4": False, "source_stamp": False},
        "signers": [],
        "raw_output": "",
        "is_debug_key": False,
    }
    apksigner = tools.get("apksigner")
    if apksigner:
        cmd = [apksigner, "verify", "--print-certs", "--verbose", str(apk_path)]
        code, stdout, stderr = run_cmd(cmd, timeout=25)
        result["raw_output"] = (stdout + ("\n" + stderr if stderr else "")).strip()
        result["verified"] = code == 0 and ("Verifies" in stdout)
        scheme_patterns = {
            "v1": r"Verified using v1 scheme.*?:\s*(true|false)",
            "v2": r"Verified using v2 scheme.*?:\s*(true|false)",
            "v3": r"Verified using v3 scheme\s*\(.*?:\s*(true|false)",
            "v3.1": r"Verified using v3\.1 scheme.*?:\s*(true|false)",
            "v4": r"Verified using v4 scheme.*?:\s*(true|false)",
            "source_stamp": r"Verified for SourceStamp:\s*(true|false)",
        }
        for key, pat in scheme_patterns.items():
            m = re.search(pat, stdout, re.IGNORECASE)
            if m:
                result["schemes"][key] = m.group(1).lower() == "true"

        signers_map: dict[int, dict[str, Any]] = {}
        for line in stdout.splitlines():
            m = re.match(r"Signer #(\d+)\s+(.*?):\s*(.*)$", line.strip())
            if m:
                idx = int(m.group(1))
                field = m.group(2).strip()
                val = m.group(3).strip()
                s = signers_map.setdefault(idx, {"id": idx})
                s[field] = val
        result["signers"] = [signers_map[k] for k in sorted(signers_map)]
        for s in result["signers"]:
            dn = s.get("certificate DN", "").lower()
            if "android debug" in dn:
                result["is_debug_key"] = True

    # Extraer fechas del certificado v1 si existe en META-INF
    if pkcs7 is not None:
        cert_files = [n for n in zf.namelist() if re.match(r"META-INF/.*\.(RSA|DSA|EC)$", n, re.IGNORECASE)]
        for cf in cert_files[:1]:
            try:
                certs = pkcs7.load_der_pkcs7_certificates(zf.read(cf))
                if certs:
                    c = certs[0]
                    result["cert_v1_validity"] = {
                        "file": cf,
                        "subject": c.subject.rfc4514_string(),
                        "issuer": c.issuer.rfc4514_string(),
                        "not_before": c.not_valid_before_utc.isoformat(),
                        "not_after": c.not_valid_after_utc.isoformat(),
                    }
                    if "android debug" in c.subject.rfc4514_string().lower():
                        result["is_debug_key"] = True
            except Exception:
                pass
    return result


# ---------------------------------------------------------------------------
# Extracción / renderizado de ícono (PNG/WebP o Vector XML -> SVG)
# ---------------------------------------------------------------------------

def _color_from_aapt(val: str) -> str:
    if not val:
        return "#3b82f6"
    v = val.strip()
    if v.startswith("0x"):
        hx = v[2:].zfill(8)
        a, r, g, b = hx[0:2], hx[2:4], hx[4:6], hx[6:8]
        if a.lower() == "ff":
            return f"#{r}{g}{b}"
        alpha = round(int(a, 16) / 255.0, 3)
        return f"rgba({int(r,16)},{int(g,16)},{int(b,16)},{alpha})"
    if v.startswith("#"):
        if len(v) == 9:  # #AARRGGBB
            a, r, g, b = v[1:3], v[3:5], v[5:7], v[7:9]
            if a.lower() == "ff":
                return f"#{r}{g}{b}"
            alpha = round(int(a, 16) / 255.0, 3)
            return f"rgba({int(r,16)},{int(g,16)},{int(b,16)},{alpha})"
        return v
    return v


def _parse_float(val: str, default: float = 0.0) -> float:
    m = re.search(r"-?\d+(?:\.\d+)?", str(val or ""))
    return float(m.group(0)) if m else default


def _vector_xmltree_to_svg_elements(node: dict[str, Any]) -> str:
    tag = node["tag"]
    attrs = node.get("attrs", {})
    if tag == "path":
        d = attrs.get("android:pathData", "")
        if not d:
            return ""
        fill = _color_from_aapt(attrs.get("android:fillColor", "")) if "android:fillColor" in attrs else "none"
        stroke = _color_from_aapt(attrs.get("android:strokeColor", "")) if "android:strokeColor" in attrs else "none"
        sw = attrs.get("android:strokeWidth", "")
        extra = ""
        if sw:
            extra += f' stroke-width="{_parse_float(sw, 1)}"'
        if "android:strokeLineCap" in attrs:
            cap = attrs["android:strokeLineCap"]
            cap_map = {"0": "butt", "1": "round", "2": "square"}
            extra += f' stroke-linecap="{cap_map.get(cap, cap)}"'
        if "android:strokeLineJoin" in attrs:
            jn = attrs["android:strokeLineJoin"]
            jn_map = {"0": "miter", "1": "round", "2": "bevel"}
            extra += f' stroke-linejoin="{jn_map.get(jn, jn)}"'
        if "android:fillAlpha" in attrs:
            extra += f' fill-opacity="{_parse_float(attrs["android:fillAlpha"], 1)}"'
        if "android:fillType" in attrs and attrs["android:fillType"] in ("1", "evenOdd"):
            extra += ' fill-rule="evenodd"'
        return f'<path d="{xml_escape(d)}" fill="{xml_escape(fill)}" stroke="{xml_escape(stroke)}"{extra}/>'
    if tag == "group":
        tx = _parse_float(attrs.get("android:translateX", "0"))
        ty = _parse_float(attrs.get("android:translateY", "0"))
        sx = _parse_float(attrs.get("android:scaleX", "1"), 1.0)
        sy = _parse_float(attrs.get("android:scaleY", "1"), 1.0)
        rot = _parse_float(attrs.get("android:rotation", "0"))
        px = _parse_float(attrs.get("android:pivotX", "0"))
        py = _parse_float(attrs.get("android:pivotY", "0"))
        transforms = []
        if tx or ty:
            transforms.append(f"translate({tx},{ty})")
        if rot:
            transforms.append(f"rotate({rot},{px},{py})")
        if sx != 1 or sy != 1:
            transforms.append(f"translate({px},{py}) scale({sx},{sy}) translate({-px},{-py})")
        inner = "".join(_vector_xmltree_to_svg_elements(c) for c in node.get("children", []))
        if transforms:
            return f'<g transform="{" ".join(transforms)}">{inner}</g>'
        return f"<g>{inner}</g>"
    if tag == "vector":
        return "".join(_vector_xmltree_to_svg_elements(c) for c in node.get("children", []))
    return ""


def _resolve_drawable_entry(apk_path: Path, aapt2: str, res_id: str, zf: zipfile.ZipFile) -> str | None:
    """Resuelve un resource id (@0x7f...) a una ruta dentro del APK mediante aapt2 dump resources."""
    if not res_id.startswith("@"):
        return res_id if res_id in zf.namelist() else None
    code, out, _ = run_cmd([aapt2, "dump", "resources", str(apk_path)], timeout=20)
    if code != 0:
        return None
    target_hex = res_id[1:].lower()
    in_block = False
    for line in out.splitlines():
        if line.strip().startswith("resource "):
            in_block = target_hex in line.lower()
            continue
        if in_block:
            m = re.search(r"\(file\)\s+(res/[^\s]+)", line)
            if m and m.group(1) in zf.namelist():
                return m.group(1)
    return None


def extract_app_icon(apk_path: Path, badging: dict[str, Any], tools: dict[str, str | None]) -> tuple[bytes, str]:
    """Devuelve (bytes, mime_type) para el ícono de la app (PNG/WebP/SVG)."""
    aapt2 = tools.get("aapt2")
    with zipfile.ZipFile(apk_path, "r") as zf:
        names = set(zf.namelist())
        candidates: list[str] = []
        if badging.get("app_icon_path"):
            candidates.append(badging["app_icon_path"])
        for p in sorted(badging.get("icons_by_density", {}).values(), reverse=True):
            if p not in candidates:
                candidates.append(p)

        # 1) Probar imagen rasterizada directa
        for c in candidates:
            if c in names and c.lower().endswith((".png", ".webp", ".jpg", ".jpeg")):
                ext = Path(c).suffix.lower().lstrip(".")
                mime = "image/jpeg" if ext == "jpg" else f"image/{ext}"
                return zf.read(c), mime

        # 2) Buscar mipmap/ic_launcher rasterizados dentro del APK
        raster_hits = sorted(
            [
                n for n in names
                if re.match(r"res/(mipmap|drawable)[^/]*/ic_launcher(_round)?\.(png|webp|jpg)$", n, re.IGNORECASE)
            ],
            key=lambda n: (
                4 if "xxxhdpi" in n else 3 if "xxhdpi" in n else 2 if "xhdpi" in n else 1 if "hdpi" in n else 0,
                zf.getinfo(n).file_size,
            ),
            reverse=True,
        )
        if raster_hits:
            chosen = raster_hits[0]
            ext = Path(chosen).suffix.lower().lstrip(".")
            mime = "image/jpeg" if ext == "jpg" else f"image/{ext}"
            return zf.read(chosen), mime

        # 3) Intentar renderizar Adaptive Icon XML (<background> + <foreground>) a SVG
        if aapt2:
            adaptive_xml = next(
                (c for c in candidates if c in names and c.lower().endswith(".xml")),
                None,
            )
            if adaptive_xml:
                code, out, _ = run_cmd([aapt2, "dump", "xmltree", str(apk_path), "--file", adaptive_xml], timeout=15)
                if code == 0:
                    tree = parse_xmltree(out)
                    layers_svg = []
                    for layer_name in ("background", "foreground"):
                        layer_node = next((ch for ch in tree["root"].get("children", []) if ch["tag"] == layer_name), None)
                        if not layer_node:
                            continue
                        dr = layer_node.get("attrs", {}).get("android:drawable", "")
                        if not dr:
                            continue
                        if dr.startswith("#") or dr.startswith("0x"):
                            layers_svg.append(f'<rect width="108" height="108" fill="{_color_from_aapt(dr)}"/>')
                            continue
                        res_file = _resolve_drawable_entry(apk_path, aapt2, dr, zf)
                        if res_file and res_file.endswith(".xml"):
                            c2, o2, _ = run_cmd([aapt2, "dump", "xmltree", str(apk_path), "--file", res_file], timeout=15)
                            if c2 == 0:
                                vtree = parse_xmltree(o2)
                                if vtree["root"]["tag"] == "vector":
                                    vw = _parse_float(vtree["root"]["attrs"].get("android:viewportWidth", "108"), 108)
                                    vh = _parse_float(vtree["root"]["attrs"].get("android:viewportHeight", "108"), 108)
                                    els = _vector_xmltree_to_svg_elements(vtree["root"])
                                    layers_svg.append(f'<svg x="0" y="0" width="108" height="108" viewBox="0 0 {vw} {vh}">{els}</svg>')
                    if layers_svg:
                        svg = (
                            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 108 108">'
                            '<defs><clipPath id="r"><rect width="108" height="108" rx="24"/></clipPath></defs>'
                            f'<g clip-path="url(#r)">{"".join(layers_svg)}</g></svg>'
                        )
                        return svg.encode("utf-8"), "image/svg+xml"

    # 4) Fallback elegante con iniciales del nombre de la app
    label = (badging.get("app_label") or badging.get("package_name") or "APK").strip()
    words = [w for w in re.split(r"[\s._-]+", label) if w]
    initials = (words[0][0] + (words[1][0] if len(words) > 1 else "")).upper()[:2] if words else "AK"
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120">'
        '<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">'
        '<stop offset="0%" stop-color="#38bdf8"/><stop offset="100%" stop-color="#6366f1"/>'
        '</linearGradient></defs>'
        '<rect width="120" height="120" rx="28" fill="url(#g)"/>'
        f'<text x="60" y="72" font-family="Segoe UI,system-ui,sans-serif" font-size="46" '
        f'font-weight="700" text-anchor="middle" fill="#fff">{xml_escape(initials)}</text>'
        '</svg>'
    )
    return svg.encode("utf-8"), "image/svg+xml"


# ---------------------------------------------------------------------------
# Auditoría rápida de seguridad y calidad
# ---------------------------------------------------------------------------

def run_security_audit(
    badging: dict[str, Any],
    manifest: dict[str, Any],
    signature: dict[str, Any],
    permissions: list[dict[str, str]],
    native_libs: list[dict[str, Any]],
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    flags = manifest["flags"]
    comps = manifest["components"]

    if flags["debuggable"]:
        findings.append({
            "severity": "warning",
            "title": "Compilación depurable (android:debuggable=true)",
            "detail": "Permite adjuntar depuradores y extraer datos en dispositivos no rooteados. Normal en APKs debug; desactivar en release.",
        })
    if signature.get("is_debug_key"):
        findings.append({
            "severity": "warning",
            "title": "Firmado con certificado de depuración (Android Debug)",
            "detail": "No apto para publicación en Google Play ni distribución final; usa una llave de release.",
        })
    if not signature.get("verified"):
        findings.append({
            "severity": "critical",
            "title": "Firma APK no verificada",
            "detail": "apksigner no pudo verificar la integridad o firma del APK. Android rechazará su instalación.",
        })
    elif not signature["schemes"].get("v2") and not signature["schemes"].get("v3"):
        findings.append({
            "severity": "warning",
            "title": "Falta firma v2/v3",
            "detail": "El APK solo usa firma v1 (o ninguna). Android 11+ exige v2 o superior para apps con targetSdk ≥ 30.",
        })
    else:
        findings.append({
            "severity": "ok",
            "title": "Firma verificada correctamente",
            "detail": "Esquemas activos: " + ", ".join(k.upper() for k, v in signature["schemes"].items() if v),
        })

    if flags["allow_backup"] is True:
        findings.append({
            "severity": "info",
            "title": "Copias de seguridad permitidas (allowBackup=true)",
            "detail": "Los datos privados pueden incluirse en respaldos del sistema. Verifica que haya reglas de exclusión para tokens o secretos.",
        })
    elif flags["allow_backup"] is False:
        findings.append({
            "severity": "ok",
            "title": "Respaldos desactivados (allowBackup=false)",
            "detail": "Reduce la exposición accidental de datos locales en backups.",
        })

    if flags["uses_cleartext_traffic"] is True:
        findings.append({
            "severity": "warning",
            "title": "Tráfico HTTP sin cifrar permitido (usesCleartextTraffic=true)",
            "detail": "La app puede comunicarse por HTTP plano. Útil para pruebas locales, pero riesgoso en redes públicas.",
        })

    if flags["test_only"]:
        findings.append({
            "severity": "info",
            "title": "Marcado como testOnly=true",
            "detail": "Android solo permite instalarlo mediante `adb install -t` (bloqueado desde el instalador normal).",
        })

    exported_unprotected = []
    for kind in ("activities", "services", "receivers", "providers"):
        for c in comps[kind]:
            if c["exported_bool"] and not c["permission"] and not c["is_launcher"]:
                exported_unprotected.append(f"{c['type']}: {c['name']}")
    if exported_unprotected:
        sample = ", ".join(exported_unprotected[:4])
        extra = f" (+{len(exported_unprotected) - 4} más)" if len(exported_unprotected) > 4 else ""
        findings.append({
            "severity": "warning",
            "title": f"{len(exported_unprotected)} componente(s) exportado(s) sin permiso",
            "detail": f"Accesibles por otras apps si no validan Intents: {sample}{extra}.",
        })

    high_perms = [p for p in permissions if p["risk"] == "high"]
    special_perms = [p for p in permissions if p["risk"] == "special"]
    if high_perms:
        findings.append({
            "severity": "info",
            "title": f"{len(high_perms)} permiso(s) de tiempo de ejecución / sensibles",
            "detail": ", ".join(p["name"].split(".")[-1] for p in high_perms[:6]) + ("..." if len(high_perms) > 6 else ""),
        })
    if special_perms:
        findings.append({
            "severity": "warning",
            "title": f"{len(special_perms)} permiso(s) especial(es) o restringido(s)",
            "detail": ", ".join(p["name"].split(".")[-1] for p in special_perms[:6]),
        })

    # Comprobar targetSdk
    try:
        target_sdk = int(badging.get("target_sdk") or 0)
    except ValueError:
        target_sdk = 0
    if target_sdk and target_sdk < 34:
        findings.append({
            "severity": "warning",
            "title": f"targetSdkVersion antiguo ({target_sdk})",
            "detail": "Google Play requiere targetSdk ≥ 34/35 para nuevas publicaciones.",
        })
    elif target_sdk:
        findings.append({
            "severity": "ok",
            "title": f"targetSdkVersion actualizado ({target_sdk} — {sdk_label(target_sdk)})",
            "detail": "Cumple con los requisitos modernos de nivel de API.",
        })

    # Alineación 16 KB en librerías nativas 64-bit
    unaligned_64 = [
        lib["path"] for lib in native_libs
        if lib.get("abi") in ("arm64-v8a", "x86_64") and lib.get("aligned_16kb") is False
    ]
    if unaligned_64:
        findings.append({
            "severity": "warning",
            "title": f"{len(unaligned_64)} librería(s) 64-bit sin alineación de 16 KB",
            "detail": "Android 15+ en dispositivos de página de 16 KB requiere PT_LOAD alineado a 16384 bytes: "
                      + ", ".join(unaligned_64[:3]),
        })
    elif any(lib.get("abi") in ("arm64-v8a", "x86_64") for lib in native_libs):
        findings.append({
            "severity": "ok",
            "title": "Librerías nativas de 64 bits alineadas a 16 KB",
            "detail": "Compatible con dispositivos Android modernos de página de memoria de 16 KB.",
        })

    return findings


# ---------------------------------------------------------------------------
# Función principal de análisis
# ---------------------------------------------------------------------------

def analyze_apk(apk_path_str: str | Path) -> dict[str, Any]:
    apk_path = Path(apk_path_str).expanduser().resolve()
    if not apk_path.exists() or not apk_path.is_file():
        raise FileNotFoundError(f"No se encontró el archivo APK: {apk_path}")

    tools = discover_tools()
    aapt2 = tools.get("aapt2")
    stat = apk_path.stat()
    hashes = compute_hashes(apk_path)

    badging: dict[str, Any] = {}
    badging_raw = ""
    if aapt2:
        code, out, err = run_cmd([aapt2, "dump", "badging", str(apk_path)], timeout=25)
        badging_raw = out if out else err
        if code == 0:
            badging = parse_badging(out)

    manifest_xml = ""
    manifest_raw = ""
    manifest_details: dict[str, Any] = {
        "flags": {
            "debuggable": False, "allow_backup": None, "uses_cleartext_traffic": None,
            "test_only": False, "extract_native_libs": None, "supports_rtl": None,
            "network_security_config": "", "app_name_class": "",
            "data_extraction_rules": "", "full_backup_content": "",
        },
        "components": {"activities": [], "services": [], "receivers": [], "providers": []},
        "custom_permissions": [], "meta_data": [], "uses_libraries": [],
        "queries": {"packages": [], "intents": []},
    }
    if aapt2:
        code, out, err = run_cmd([aapt2, "dump", "xmltree", str(apk_path), "--file", "AndroidManifest.xml"], timeout=25)
        manifest_raw = out if out else err
        if code == 0:
            tree = parse_xmltree(out)
            manifest_xml = '<?xml version="1.0" encoding="utf-8"?>\n' + node_to_xml(tree["root"], tree["namespaces"])
            manifest_details = extract_manifest_details(tree)

    entries: list[dict[str, Any]] = []
    cat_compressed: dict[str, int] = defaultdict(int)
    cat_uncompressed: dict[str, int] = defaultdict(int)
    cat_count: dict[str, int] = defaultdict(int)
    dex_files: list[dict[str, Any]] = []
    all_classes: list[str] = []
    native_libs: list[dict[str, Any]] = []
    abis_size: dict[str, int] = defaultdict(int)

    with zipfile.ZipFile(apk_path, "r") as zf:
        signature = parse_apksigner(apk_path, tools, zf)
        for info in zf.infolist():
            cat = categorize_entry(info.filename)
            cat_compressed[cat] += info.compress_size
            cat_uncompressed[cat] += info.file_size
            cat_count[cat] += 1
            ratio = round((1 - info.compress_size / info.file_size) * 100, 1) if info.file_size > 0 else 0.0
            entries.append({
                "path": info.filename,
                "category": cat,
                "size": info.file_size,
                "compressed": info.compress_size,
                "ratio": ratio,
                "crc": f"{info.CRC:08x}",
                "compress_type": "Deflate" if info.compress_type == zipfile.ZIP_DEFLATED else "Stored",
            })

            if cat == "DEX":
                dex_info = parse_dex(info.filename, zf.read(info.filename))
                all_classes.extend(dex_info.pop("_classes", []))
                dex_files.append(dex_info)

            if cat == "Nativo":
                parts = info.filename.split("/")
                abi = parts[1] if len(parts) > 2 else "unknown"
                abis_size[abi] += info.file_size
                elf = inspect_elf_alignment(zf.read(info.filename)[:4096])
                native_libs.append({
                    "path": info.filename,
                    "abi": abi,
                    "name": parts[-1],
                    "size": info.file_size,
                    "compressed": info.compress_size,
                    **elf,
                })

    # Ordenar entradas por tamaño descendente
    entries.sort(key=lambda e: e["compressed"], reverse=True)
    dex_files.sort(key=lambda d: d["name"])
    native_libs.sort(key=lambda l: (l["abi"], -l["size"]))

    # Paquetes DEX principales
    pkg_counter: Counter[str] = Counter()
    for cls in all_classes:
        parts = cls.split(".")
        if len(parts) >= 3:
            prefix = ".".join(parts[:3])
        elif len(parts) == 2:
            prefix = ".".join(parts[:2])
        else:
            prefix = "(raíz)"
        pkg_counter[prefix] += 1

    top_packages = [{"package": k, "classes": v} for k, v in pkg_counter.most_common(40)]

    # Desglose de tamaño
    total_compressed = sum(cat_compressed.values()) or 1
    size_breakdown = sorted(
        [
            {
                "category": cat,
                "files": cat_count[cat],
                "uncompressed": cat_uncompressed[cat],
                "compressed": cat_compressed[cat],
                "pct": round(cat_compressed[cat] / total_compressed * 100, 1),
            }
            for cat in cat_compressed
        ],
        key=lambda x: x["compressed"],
        reverse=True,
    )

    pkg_name = badging.get("package_name", "")
    perms = [describe_permission(p, pkg_name) for p in dict.fromkeys(badging.get("permissions", []))]
    risk_order = {"special": 0, "high": 1, "custom": 2, "normal": 3}
    perms.sort(key=lambda p: (risk_order.get(p["risk"], 9), p["name"]))

    # Muestras de cadenas de recursos (strings)
    strings_sample: list[str] = []
    strings_total = 0
    if aapt2:
        code, out, _ = run_cmd([aapt2, "dump", "strings", str(apk_path)], timeout=15)
        if code == 0:
            m_tot = re.search(r"String pool of (\d+)", out)
            if m_tot:
                strings_total = int(m_tot.group(1))
            for line in out.splitlines()[1:]:
                m = re.match(r"String #\d+\s*:\s*(.*)$", line)
                if m:
                    s = m.group(1)
                    if not s.startswith("res/") and len(s) <= 220 and s.strip():
                        strings_sample.append(s)
                        if len(strings_sample) >= 500:
                            break

    audit = run_security_audit(badging, manifest_details, signature, perms, native_libs)

    return {
        "file": {
            "name": apk_path.name,
            "path": str(apk_path),
            "size_bytes": stat.st_size,
            "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
            **hashes,
        },
        "app": {
            "label": badging.get("app_label") or apk_path.stem,
            "package_name": pkg_name,
            "version_name": badging.get("version_name", ""),
            "version_code": badging.get("version_code", ""),
            "min_sdk": badging.get("min_sdk", ""),
            "min_sdk_label": sdk_label(badging.get("min_sdk")),
            "target_sdk": badging.get("target_sdk", ""),
            "target_sdk_label": sdk_label(badging.get("target_sdk")),
            "compile_sdk": badging.get("compile_sdk", ""),
            "compile_sdk_label": sdk_label(badging.get("compile_sdk")),
            "launchable_activity": badging.get("launchable_activity", ""),
            "icon_path": badging.get("app_icon_path", ""),
            "supports_screens": badging.get("supports_screens", []),
            "locales": badging.get("locales", []),
            "labels_by_locale": badging.get("labels_by_locale", {}),
            "densities": badging.get("densities", []),
            "native_code": badging.get("native_code", []),
        },
        "manifest": {
            "xml": manifest_xml,
            "raw_tree": manifest_raw[:200000],
            "flags": manifest_details["flags"],
            "meta_data": manifest_details["meta_data"],
            "uses_libraries": manifest_details["uses_libraries"],
            "queries": manifest_details["queries"],
            "custom_permissions": manifest_details["custom_permissions"],
        },
        "permissions": perms,
        "features": {
            "required": badging.get("features", []),
            "optional": badging.get("features_not_required", []),
        },
        "components": manifest_details["components"],
        "signature": signature,
        "dex": {
            "files": dex_files,
            "total_classes": sum(d.get("classes_count", 0) for d in dex_files if d.get("valid")),
            "total_methods": sum(d.get("methods", 0) for d in dex_files if d.get("valid")),
            "total_strings": sum(d.get("strings", 0) for d in dex_files if d.get("valid")),
            "top_packages": top_packages,
            "classes_sample": sorted(all_classes)[:2500],
            "classes_total_loaded": len(all_classes),
        },
        "native": {
            "abis": [
                {"abi": k, "size": v}
                for k, v in sorted(abis_size.items(), key=lambda item: item[1], reverse=True)
            ],
            "libs": native_libs,
        },
        "size_breakdown": size_breakdown,
        "files_count": len(entries),
        "total_uncompressed": sum(cat_uncompressed.values()),
        "total_compressed": sum(cat_compressed.values()),
        "files": entries,
        "strings": {
            "total_pool": strings_total,
            "sample": strings_sample,
        },
        "audit": audit,
        "tools_used": tools,
        "badging_raw": badging_raw,
        "analyzed_at": datetime.now(tz=timezone.utc).isoformat(),
    }


def read_apk_entry_preview(apk_path: Path, entry_path: str) -> dict[str, Any]:
    tools = discover_tools()
    with zipfile.ZipFile(apk_path, "r") as zf:
        if entry_path not in zf.namelist():
            raise FileNotFoundError(f"Entrada no encontrada en APK: {entry_path}")
        info = zf.getinfo(entry_path)
        lower = entry_path.lower()

        if lower.endswith((".png", ".webp", ".jpg", ".jpeg", ".gif", ".bmp")):
            return {"kind": "image", "size": info.file_size}

        # XML binario compilado (aapt2 dump xmltree)
        if lower.endswith(".xml") and tools.get("aapt2"):
            raw = zf.read(entry_path)
            if not raw.lstrip().startswith(b"<"):
                code, out, err = run_cmd(
                    [tools["aapt2"], "dump", "xmltree", str(apk_path), "--file", entry_path],
                    timeout=15,
                )
                if code == 0:
                    tree = parse_xmltree(out)
                    xml = '<?xml version="1.0" encoding="utf-8"?>\n' + node_to_xml(tree["root"], tree["namespaces"])
                    return {"kind": "text", "format": "xml", "content": xml, "raw_note": "Decodificado desde XML binario con aapt2", "size": info.file_size}
                return {"kind": "text", "format": "txt", "content": out or err, "size": info.file_size}

        data = zf.read(entry_path)
        if lower.endswith((".txt", ".json", ".xml", ".properties", ".version", ".md", ".html", ".css", ".js", ".cfg", ".conf", ".pro", ".mf", ".sf", ".kotlin_builtins")):
            return {
                "kind": "text",
                "format": Path(lower).suffix.lstrip("."),
                "content": data[:200000].decode("utf-8", errors="replace"),
                "truncated": len(data) > 200000,
                "size": info.file_size,
            }

        # Fallback: hexdump corto para binarios
        sample = data[:512]
        lines = []
        for off in range(0, len(sample), 16):
            chunk = sample[off:off + 16]
            hx = " ".join(f"{b:02x}" for b in chunk)
            asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{off:08x}  {hx:<47}  {asc}")
        return {
            "kind": "hex",
            "content": "\n".join(lines),
            "size": info.file_size,
            "note": "Archivo binario (se muestran los primeros 512 bytes).",
        }


def build_markdown_report(data: dict[str, Any]) -> str:
    app = data["app"]
    f = data["file"]
    sig = data["signature"]
    flags = data["manifest"]["flags"]
    lines = [
        f"# Informe de APK: {app['label']}",
        "",
        f"- **Archivo:** `{f['name']}` ({f['size_bytes'] / (1024*1024):.2f} MB)",
        f"- **Ruta:** `{f['path']}`",
        f"- **SHA-256:** `{f['sha256']}`",
        f"- **Paquete:** `{app['package_name']}`",
        f"- **Versión:** `{app['version_name']}` (code `{app['version_code']}`)",
        f"- **SDK:** min `{app['min_sdk']}` ({app['min_sdk_label']}) / target `{app['target_sdk']}` ({app['target_sdk_label']}) / compile `{app['compile_sdk']}`",
        f"- **Actividad inicial:** `{app['launchable_activity']}`",
        f"- **ABIs:** {', '.join(app['native_code']) or 'Ninguna (universal)'}",
        f"- **Idiomas:** {len(app['locales'])}",
        f"- **Debuggable:** `{flags['debuggable']}` | **allowBackup:** `{flags['allow_backup']}` | **cleartextTraffic:** `{flags['uses_cleartext_traffic']}`",
        "",
        "## Firma",
        f"- **Verificada:** `{sig['verified']}`",
        f"- **Llave Debug:** `{sig.get('is_debug_key', False)}`",
        f"- **Esquemas:** " + ", ".join(f"{k}={v}" for k, v in sig["schemes"].items()),
        "",
        "## Auditoría Rápida",
    ]
    for item in data["audit"]:
        lines.append(f"- **[{item['severity'].upper()}] {item['title']}:** {item['detail']}")
    lines.extend(["", f"## Permisos ({len(data['permissions'])})"])
    for p in data["permissions"]:
        lines.append(f"- `{p['name']}` *({p['risk']} / {p['category']})* — {p['description']}")
    lines.extend([
        "",
        "## Resumen de Componentes",
        f"- Activities: {len(data['components']['activities'])}",
        f"- Services: {len(data['components']['services'])}",
        f"- Receivers: {len(data['components']['receivers'])}",
        f"- Providers: {len(data['components']['providers'])}",
        "",
        "## Arquitectura y DEX",
        f"- Archivos DEX: {len(data['dex']['files'])}",
        f"- Clases totales: {data['dex']['total_classes']:,}",
        f"- Métodos totales: {data['dex']['total_methods']:,}",
        f"- Librerías nativas (`.so`): {len(data['native']['libs'])}",
    ])
    return "\n".join(lines) + "\n"


def discover_local_apks(search_root: Path | None = None) -> list[dict[str, Any]]:
    root = search_root or Path(r"C:\Users\Drhapso\Documents\PROYECTOS IA INDEPENDIENTES")
    found: list[dict[str, Any]] = []
    if not root.is_dir():
        return found
    for dirpath, dirnames, filenames in os.walk(root):
        # Saltar carpetas enormes irrelevantes
        dirnames[:] = [
            d for d in dirnames
            if d not in ("node_modules", ".git", ".gradle", ".kotlin", "__pycache__", "intermediates", "tmp", "cache")
        ]
        for fn in filenames:
            if fn.lower().endswith(".apk"):
                p = Path(dirpath) / fn
                try:
                    st = p.stat()
                    found.append({
                        "name": fn,
                        "path": str(p),
                        "size_bytes": st.st_size,
                        "modified": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                    })
                except OSError:
                    pass
    found.sort(key=lambda x: x["modified"], reverse=True)
    return found[:50]
