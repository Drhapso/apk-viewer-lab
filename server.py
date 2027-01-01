"""Servidor HTTP local para APK Lab — Visor e Inspector de APK con control de emulador local."""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import re
import subprocess
import sys
import threading
import time
import uuid
import webbrowser
import zipfile
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
UPLOADS_DIR = BASE_DIR / "uploads"
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

sys.path.insert(0, str(BASE_DIR))

from apk_analyzer import (  # noqa: E402
    analyze_apk,
    build_markdown_report,
    discover_local_apks,
    discover_tools,
    extract_app_icon,
    read_apk_entry_preview,
    run_cmd,
)

# Cache simple en memoria: apk_id -> {path, data, icon}
CACHE_LOCK = threading.Lock()
APK_CACHE: dict[str, dict[str, Any]] = {}

# Registro de trabajos en segundo plano del emulador
JOBS_LOCK = threading.Lock()
EMU_JOBS: list[dict[str, Any]] = []
DEFAULT_PROFILES = [
    "small_phone",
    "medium_phone",
    "medium_tablet",
    "foldable_1_1",
    "foldable_4_3",
    "small_desktop",
    "medium_desktop",
    "large_desktop",
]
ALLOWED_KEYEVENTS = {
    "KEYCODE_BACK",
    "KEYCODE_HOME",
    "KEYCODE_APP_SWITCH",
    "KEYCODE_ENTER",
    "KEYCODE_DPAD_UP",
    "KEYCODE_DPAD_DOWN",
    "KEYCODE_WAKEUP",
}
ALLOWED_GPU_MODES = {
    "swiftshader_indirect",
    "angle_indirect",
    "host",
    "auto",
    "off",
}


def _build_android_env(tools: dict[str, str | None]) -> dict[str, str]:
    """Construye un entorno que prioriza SDK platform-tools/adb.exe sobre C:\\Windows\\adb.exe."""
    env = dict(os.environ)
    sdk_root = tools.get("sdk_root")
    if sdk_root:
        env["ANDROID_HOME"] = sdk_root
        env["ANDROID_SDK_ROOT"] = sdk_root
        pt = str(Path(sdk_root) / "platform-tools")
        emu = str(Path(sdk_root) / "emulator")
        old_path = env.get("PATH", "")
        env["PATH"] = os.pathsep.join([pt, emu, old_path])
    return env


def _detect_adb_conflict(tools: dict[str, str | None]) -> dict[str, Any] | None:
    """Detecta si existe un adb.exe antiguo en C:\\Windows\\ que choca con SDK platform-tools."""
    if os.name != "nt":
        return None
    win_adb = Path(r"C:\Windows\adb.exe")
    sdk_adb = tools.get("adb")
    if win_adb.exists() and sdk_adb and Path(sdk_adb).resolve() != win_adb.resolve():
        return {
            "system_adb": str(win_adb),
            "sdk_adb": sdk_adb,
            "message": (
                "Se detectó un adb.exe antiguo en C:\\Windows\\adb.exe que entra en conflicto con el del Android SDK "
                "y reinicia el servidor ADB. APK Lab ahora fuerza platform-tools en PATH al iniciar el emulador, "
                "pero se recomienda renombrar o quitar C:\\Windows\\adb.exe."
            ),
        }
    return None


def _has_running_emu_job() -> bool:
    with JOBS_LOCK:
        return any(j["status"] == "running" for j in EMU_JOBS)


def make_apk_id(path: Path) -> str:
    st = path.stat()
    raw = f"{path.resolve()}|{st.st_size}|{st.st_mtime_ns}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def get_or_analyze(path_str: str) -> tuple[str, dict[str, Any]]:
    p = Path(path_str).expanduser().resolve()
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f"Archivo no encontrado: {p}")
    if p.suffix.lower() not in (".apk", ".zip"):
        raise ValueError("El archivo debe tener extensión .apk")
    apk_id = make_apk_id(p)
    with CACHE_LOCK:
        cached = APK_CACHE.get(apk_id)
        if cached:
            return apk_id, cached["data"]
    data = analyze_apk(p)
    with CACHE_LOCK:
        APK_CACHE[apk_id] = {"path": p, "data": data, "icon": None}
    return apk_id, data


# ---------------------------------------------------------------------------
# Utilidades rápidas de SDK, AVD y trabajos de emulador
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


def _clean_cli_lines(text: str) -> list[str]:
    out: list[str] = []
    for line in (text or "").splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith(("OpenJDK 64-Bit Server VM warning", "WARNING: UseAllWindowsProcessorGroups")):
            continue
        out.append(s)
    return out


def _scan_sdk_packages(sdk_root: str | None) -> list[str]:
    """Lee paquetes instalados directamente desde el disco (instantáneo)."""
    if not sdk_root:
        return []
    root = Path(sdk_root)
    if not root.is_dir():
        return []
    found: list[str] = []
    if (root / "emulator" / "emulator.exe").exists() or (root / "emulator" / "emulator").exists():
        found.append("emulator")
    if (root / "platform-tools" / "adb.exe").exists() or (root / "platform-tools" / "adb").exists():
        found.append("platform-tools")
    for sub in ("build-tools", "platforms"):
        d = root / sub
        if d.is_dir():
            for child in sorted(d.iterdir()):
                if child.is_dir():
                    found.append(f"{sub}/{child.name}")
    sys_dir = root / "system-images"
    if sys_dir.is_dir():
        for api_dir in sorted(sys_dir.iterdir()):
            if not api_dir.is_dir():
                continue
            for tag_dir in sorted(api_dir.iterdir()):
                if not tag_dir.is_dir():
                    continue
                for abi_dir in sorted(tag_dir.iterdir()):
                    if abi_dir.is_dir():
                        found.append(f"system-images/{api_dir.name}/{tag_dir.name}/{abi_dir.name}")
    return found


def _list_avds_fast(tools: dict[str, str | None], online_emulators: dict[str, str]) -> list[dict[str, Any]]:
    """Lista AVDs desde ~/.android/avd (y emulator -list-avds como respaldo) con estado real."""
    avd_names: dict[str, dict[str, Any]] = {}
    avd_dir = Path(os.path.expanduser("~")) / ".android" / "avd"
    if avd_dir.is_dir():
        for ini in sorted(avd_dir.glob("*.ini")):
            name = ini.stem
            info: dict[str, Any] = {"name": name, "path": "", "target": ""}
            try:
                for line in ini.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("path="):
                        info["path"] = line.split("=", 1)[1].strip()
                    elif line.startswith("target="):
                        info["target"] = line.split("=", 1)[1].strip()
            except OSError:
                pass
            avd_names[name] = info

    if not avd_names and tools.get("emulator"):
        code, out, _ = run_cmd([tools["emulator"], "-list-avds"], timeout=10)
        if code == 0:
            for line in _clean_cli_lines(out):
                if line and not line.startswith("INFO"):
                    avd_names[line] = {"name": line, "path": "", "target": ""}

    # Asociar serial si algún emulador encendido coincide por avd name
    results: list[dict[str, Any]] = []
    for name, info in sorted(avd_names.items()):
        serial = online_emulators.get(name)
        results.append({
            "name": name,
            "path": info["path"],
            "target": info["target"],
            "status": "online" if serial else "offline",
            "serial": serial,
        })
    return results


def _get_devices_and_avd_map(tools: dict[str, str | None]) -> tuple[list[dict[str, str]], dict[str, str]]:
    devices: list[dict[str, str]] = []
    avd_serial_map: dict[str, str] = {}
    adb = tools.get("adb")
    if not adb:
        return devices, avd_serial_map

    code, out, _ = run_cmd([adb, "devices", "-l"], timeout=10)
    if code != 0:
        return devices, avd_serial_map

    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        detail = " ".join(parts[2:])
        avd_name = ""
        if serial.startswith("emulator-") and state == "device":
            c2, o2, _ = run_cmd([adb, "-s", serial, "emu", "avd", "name"], timeout=5)
            if c2 == 0:
                lines = [ln.strip() for ln in o2.splitlines() if ln.strip() and ln.strip() != "OK"]
                if lines:
                    avd_name = lines[0]
                    avd_serial_map[avd_name] = serial
        devices.append({
            "serial": serial,
            "state": state,
            "detail": detail,
            "kind": "emulator" if serial.startswith("emulator-") else "physical",
            "avd_name": avd_name,
        })
    return devices, avd_serial_map


def _get_ram_gb() -> float | None:
    if os.name != "nt":
        return None
    try:
        import ctypes

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            return round(stat.ullTotalPhys / (1024 ** 3), 1)
    except Exception:
        pass
    return None


def _get_jobs_snapshot() -> list[dict[str, Any]]:
    with JOBS_LOCK:
        return [dict(j, output=list(j["output"])) for j in EMU_JOBS[:20]]


def _start_emu_job(action: str, target: str, cmd: list[str], timeout: int = 240, env: dict[str, str] | None = None) -> dict[str, Any]:
    job_id = uuid.uuid4().hex[:10]
    job: dict[str, Any] = {
        "id": job_id,
        "action": action,
        "target": target,
        "cmd": " ".join(cmd),
        "status": "running",
        "output": [f"Ejecutando: {' '.join(cmd)}"],
        "error": None,
        "created_at": _now_iso(),
        "completed_at": None,
    }
    with JOBS_LOCK:
        EMU_JOBS.insert(0, job)
        del EMU_JOBS[25:]

    def runner() -> None:
        creationflags = 0x08000000 if os.name == "nt" else 0
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creationflags,
            )
            deadline = time.time() + timeout
            assert proc.stdout is not None
            buf = ""
            while True:
                chunk = proc.stdout.read(128)
                if not chunk:
                    if buf.strip():
                        for c in _clean_cli_lines(buf):
                            with JOBS_LOCK:
                                job["output"].append(c)
                    break
                buf += chunk
                # Separar tanto por \n como por \r para mostrar barras de progreso en vivo
                parts = re.split(r"[\r\n]+", buf)
                buf = parts.pop() if parts else ""
                for part in parts:
                    s = part.strip()
                    if not s or s.startswith(("OpenJDK 64-Bit Server VM warning", "WARNING: UseAllWindowsProcessorGroups")):
                        continue
                    with JOBS_LOCK:
                        # Reemplazar línea de progreso repetida en vez de inundar el log
                        if "%" in s and job["output"] and "%" in job["output"][-1] and s.split("[", 1)[0].strip() == job["output"][-1].split("[", 1)[0].strip():
                            job["output"][-1] = s
                        else:
                            job["output"].append(s)
                            if len(job["output"]) > 200:
                                job["output"] = job["output"][-200:]
                if time.time() > deadline:
                    proc.kill()
                    with JOBS_LOCK:
                        job["status"] = "failed"
                        job["error"] = f"Timeout después de {timeout}s."
                        job["completed_at"] = _now_iso()
                    return
            proc.wait(timeout=10)
            with JOBS_LOCK:
                if proc.returncode == 0:
                    job["status"] = "completed"
                    job["output"].append("Operación completada correctamente.")
                else:
                    job["status"] = "failed"
                    job["error"] = f"El comando terminó con código {proc.returncode}."
                job["completed_at"] = _now_iso()
        except Exception as exc:
            with JOBS_LOCK:
                job["status"] = "failed"
                job["error"] = str(exc)
                job["completed_at"] = _now_iso()

    t = threading.Thread(target=runner, daemon=True)
    t.start()
    return dict(job, output=list(job["output"]))


def _start_direct_emulator_job(
    device: str,
    tools: dict[str, str | None],
    gpu: str,
    cold: bool,
    headless: bool,
    no_boot_anim: bool,
) -> dict[str, Any]:
    """Lanza emulator.exe directamente con PATH limpio (SDK adb v41) y modo GPU explícito."""
    emu = tools["emulator"]
    adb = tools.get("adb")
    env = _build_android_env(tools)
    cmd = [emu, f"@{device}", "-gpu", gpu]
    if cold:
        cmd.append("-no-snapshot-load")
    if headless:
        cmd.append("-no-window")
    if no_boot_anim:
        cmd.append("-no-boot-anim")

    job_id = uuid.uuid4().hex[:10]
    job: dict[str, Any] = {
        "id": job_id,
        "action": "start",
        "target": device,
        "cmd": " ".join(cmd),
        "status": "running",
        "output": [
            f"Lanzando: {' '.join(cmd)}",
            f"GPU: {gpu} | PATH prioriza SDK platform-tools",
        ],
        "error": None,
        "created_at": _now_iso(),
        "completed_at": None,
    }
    with JOBS_LOCK:
        EMU_JOBS.insert(0, job)
        del EMU_JOBS[25:]

    def runner() -> None:
        creationflags = 0x08000000 if os.name == "nt" else 0
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creationflags,
            )
            with JOBS_LOCK:
                job["output"].append(f"Emulador iniciado (PID {proc.pid}). Esperando arranque de Android…")

            def drain_stdout() -> None:
                assert proc.stdout is not None
                for raw in iter(proc.stdout.readline, ""):
                    for line in _clean_cli_lines(raw):
                        if any(k in line for k in ("ERROR", "WARNING", "WHPX", "Hypervisor", "gpu", "GPU", "OpenGL", "Vulkan", "Successfully")):
                            with JOBS_LOCK:
                                job["output"].append(line)
                                if len(job["output"]) > 200:
                                    job["output"] = job["output"][-200:]

            threading.Thread(target=drain_stdout, daemon=True).start()

            if not adb:
                with JOBS_LOCK:
                    job["status"] = "completed"
                    job["output"].append("Emulador lanzado (adb no encontrado para verificar boot).")
                    job["completed_at"] = _now_iso()
                return

            # Esperar hasta 240s a que sys.boot_completed == 1 usando SDK adb
            deadline = time.time() + 240
            last_note = 0.0
            while time.time() < deadline:
                if proc.poll() is not None:
                    with JOBS_LOCK:
                        job["status"] = "failed"
                        job["error"] = f"El emulador se cerró antes de completar el arranque (código {proc.returncode})."
                        job["completed_at"] = _now_iso()
                    return
                r_dev = subprocess.run(
                    [adb, "devices"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace",
                    env=env, timeout=8, creationflags=creationflags,
                )
                serial = None
                for ln in r_dev.stdout.splitlines()[1:]:
                    parts = ln.strip().split()
                    if len(parts) >= 2 and parts[0].startswith("emulator-") and parts[1] == "device":
                        serial = parts[0]
                        break
                if serial:
                    r_boot = subprocess.run(
                        [adb, "-s", serial, "shell", "getprop", "sys.boot_completed"],
                        capture_output=True, text=True, encoding="utf-8", errors="replace",
                        env=env, timeout=8, creationflags=creationflags,
                    )
                    if r_boot.stdout.strip() == "1":
                        with JOBS_LOCK:
                            job["status"] = "completed"
                            job["output"].append(f"Android arrancó completamente en {serial}.")
                            job["completed_at"] = _now_iso()
                        return
                now = time.time()
                if now - last_note >= 15:
                    elapsed = int(now - (deadline - 240))
                    state_txt = f"{serial} arrancando…" if serial else "esperando conexión ADB…"
                    with JOBS_LOCK:
                        job["output"].append(f"[{elapsed}s] {state_txt}")
                    last_note = now
                time.sleep(3)

            with JOBS_LOCK:
                job["status"] = "failed"
                job["error"] = "Tiempo de espera agotado (240s) esperando sys.boot_completed."
                job["completed_at"] = _now_iso()
        except Exception as exc:
            with JOBS_LOCK:
                job["status"] = "failed"
                job["error"] = str(exc)
                job["completed_at"] = _now_iso()

    threading.Thread(target=runner, daemon=True).start()
    return dict(job, output=list(job["output"]))


def _safe_avd_name(name: str) -> str:
    s = (name or "").strip()
    if not s or not re.fullmatch(r"[A-Za-z0-9._-]+", s):
        raise ValueError("Nombre de dispositivo/AVD no válido.")
    return s


def get_emulator_profiles(tools: dict[str, str | None]) -> list[str]:
    cli = tools.get("android_cli")
    if not cli:
        return list(DEFAULT_PROFILES)
    code, out, _ = run_cmd([cli, "emulator", "create", "--list-profiles"], timeout=15)
    if code == 0:
        lines = [ln for ln in _clean_cli_lines(out) if re.fullmatch(r"[a-z0-9_]+", ln)]
        if lines:
            return lines
    return list(DEFAULT_PROFILES)


def get_environment_status() -> dict[str, Any]:
    tools = discover_tools()
    installed_sdk = _scan_sdk_packages(tools.get("sdk_root"))
    devices, avd_serial_map = _get_devices_and_avd_map(tools)
    avds = _list_avds_fast(tools, avd_serial_map)

    return {
        "tools": tools,
        "devices": devices,
        "avds": avds,
        "installed_sdk": installed_sdk,
        "has_emulator": bool(tools.get("emulator")) or ("emulator" in installed_sdk),
        "has_system_image": any(p.startswith("system-images/") for p in installed_sdk),
        "system_images": [p for p in installed_sdk if p.startswith("system-images/")],
        "emulator_profiles": list(DEFAULT_PROFILES),
        "adb_conflict": _detect_adb_conflict(tools),
        "jobs": _get_jobs_snapshot(),
        "ram_gb": _get_ram_gb(),
        "local_apks": discover_local_apks(),
    }


def parse_multipart_file(content_type: str, body: bytes) -> tuple[str, bytes]:
    m = re.search(r"boundary=([^;\s]+)", content_type)
    if not m:
        raise ValueError("Multipart sin boundary.")
    boundary = m.group(1).strip('"').encode("latin-1")
    parts = body.split(b"--" + boundary)
    for part in parts:
        if b"Content-Disposition" not in part:
            continue
        sep = b"\r\n\r\n"
        idx = part.find(sep)
        if idx == -1:
            continue
        headers = part[:idx].decode("utf-8", errors="replace")
        payload = part[idx + 4:]
        if payload.endswith(b"\r\n"):
            payload = payload[:-2]
        fn_match = re.search(r'filename="([^"]+)"', headers)
        if fn_match:
            return Path(fn_match.group(1)).name, payload
    raise ValueError("No se encontró archivo en la carga.")


class ApkLabHandler(BaseHTTPRequestHandler):
    server_version = "ApkLab/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        sys.stderr.write(f"[APK Lab] {self.address_string()} - {format % args}\n")

    def _send_json(self, payload: Any, status: int = 200) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(self, data: bytes, mime: str, status: int = 200, filename: str | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        if filename:
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", filename)
            self.send_header("Content-Disposition", f'attachment; filename="{safe}"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        try:
            if path == "/api/status":
                self._send_json(get_environment_status())
                return

            if path == "/api/emulator/profiles":
                self._send_json({"profiles": get_emulator_profiles(discover_tools())})
                return

            if path == "/api/emulator/jobs":
                self._send_json({"jobs": _get_jobs_snapshot()})
                return

            if path == "/api/emulator/screenshot":
                serial = (qs.get("serial") or [""])[0].strip()
                if not serial or not re.fullmatch(r"[A-Za-z0-9._:-]+", serial):
                    self._send_json({"error": "Serial de dispositivo no válido."}, 400)
                    return
                adb = discover_tools().get("adb")
                if not adb:
                    self._send_json({"error": "adb no disponible."}, 400)
                    return
                creationflags = 0x08000000 if os.name == "nt" else 0
                proc = subprocess.run(
                    [adb, "-s", serial, "exec-out", "screencap", "-p"],
                    capture_output=True,
                    timeout=15,
                    creationflags=creationflags,
                )
                if proc.returncode != 0 or not proc.stdout.startswith(b"\x89PNG"):
                    err_txt = proc.stderr.decode("utf-8", errors="replace").strip() or "No se pudo capturar pantalla."
                    self._send_json({"error": err_txt}, 500)
                    return
                self._send_bytes(proc.stdout, "image/png")
                return

            if path == "/api/apks":
                self._send_json({"apks": discover_local_apks()})
                return

            if path == "/api/icon":
                apk_id = (qs.get("id") or [""])[0]
                with CACHE_LOCK:
                    entry = APK_CACHE.get(apk_id)
                if not entry:
                    self._send_json({"error": "APK no cargado en memoria"}, 404)
                    return
                if entry["icon"] is None:
                    icon_bytes, mime = extract_app_icon(
                        entry["path"],
                        {
                            "app_label": entry["data"]["app"]["label"],
                            "package_name": entry["data"]["app"]["package_name"],
                            "app_icon_path": entry["data"]["app"]["icon_path"],
                            "icons_by_density": {},
                        },
                        entry["data"]["tools_used"],
                    )
                    with CACHE_LOCK:
                        entry["icon"] = (icon_bytes, mime)
                data, mime = entry["icon"]
                self._send_bytes(data, mime)
                return

            if path == "/api/preview":
                apk_id = (qs.get("id") or [""])[0]
                file_path = (qs.get("file") or [""])[0]
                with CACHE_LOCK:
                    entry = APK_CACHE.get(apk_id)
                if not entry:
                    self._send_json({"error": "APK no cargado"}, 404)
                    return
                res = read_apk_entry_preview(entry["path"], file_path)
                self._send_json(res)
                return

            if path == "/api/entry":
                apk_id = (qs.get("id") or [""])[0]
                file_path = (qs.get("file") or [""])[0]
                download = (qs.get("download") or ["0"])[0] == "1"
                with CACHE_LOCK:
                    entry = APK_CACHE.get(apk_id)
                if not entry:
                    self._send_json({"error": "APK no cargado"}, 404)
                    return
                with zipfile.ZipFile(entry["path"], "r") as zf:
                    if file_path not in zf.namelist():
                        self._send_json({"error": "Archivo no encontrado en APK"}, 404)
                        return
                    data = zf.read(file_path)
                mime = mimetypes.guess_type(file_path)[0] or "application/octet-stream"
                self._send_bytes(data, mime, filename=Path(file_path).name if download else None)
                return

            if path == "/api/report":
                apk_id = (qs.get("id") or [""])[0]
                fmt = (qs.get("format") or ["md"])[0]
                with CACHE_LOCK:
                    entry = APK_CACHE.get(apk_id)
                if not entry:
                    self._send_json({"error": "APK no cargado"}, 404)
                    return
                pkg = entry["data"]["app"]["package_name"] or entry["data"]["file"]["name"]
                if fmt == "json":
                    self._send_bytes(
                        json.dumps(entry["data"], ensure_ascii=False, indent=2).encode("utf-8"),
                        "application/json; charset=utf-8",
                        filename=f"{pkg}-report.json",
                    )
                else:
                    md = build_markdown_report(entry["data"])
                    self._send_bytes(
                        md.encode("utf-8"),
                        "text/markdown; charset=utf-8",
                        filename=f"{pkg}-report.md",
                    )
                return

            # Archivos estáticos
            if path == "/":
                target = STATIC_DIR / "index.html"
            else:
                rel = path.lstrip("/")
                target = (STATIC_DIR / rel).resolve()
                if not str(target).startswith(str(STATIC_DIR.resolve())):
                    self._send_json({"error": "Ruta no permitida"}, 403)
                    return
            if not target.exists() or not target.is_file():
                self._send_json({"error": "No encontrado"}, 404)
                return
            mime = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if mime.startswith("text/") or target.suffix in (".js", ".css", ".html", ".json"):
                mime += "; charset=utf-8"
            self._send_bytes(target.read_bytes(), mime)
        except Exception as exc:
            self._send_json({"error": str(exc)}, 500)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            if path == "/api/analyze":
                body = self._read_json_body()
                apk_path = body.get("path", "").strip().strip('"')
                if not apk_path:
                    self._send_json({"error": "Debes indicar la ruta del archivo APK."}, 400)
                    return
                apk_id, data = get_or_analyze(apk_path)
                self._send_json({"id": apk_id, "analysis": data})
                return

            if path == "/api/upload":
                ct = self.headers.get("Content-Type", "")
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 500 * 1024 * 1024:
                    self._send_json({"error": "Tamaño de archivo no válido (máx. 500 MB)."}, 400)
                    return
                body = self.rfile.read(length)
                orig_name, payload = parse_multipart_file(ct, body)
                safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", orig_name)
                if not safe_name.lower().endswith(".apk"):
                    self._send_json({"error": "Solo se permiten archivos .apk."}, 400)
                    return
                dest = UPLOADS_DIR / safe_name
                dest.write_bytes(payload)
                apk_id, data = get_or_analyze(str(dest))
                self._send_json({"id": apk_id, "analysis": data})
                return

            if path == "/api/emulator/create":
                if _has_running_emu_job():
                    self._send_json({"error": "Ya hay una operación del emulador en curso. Espera a que termine."}, 409)
                    return
                body = self._read_json_body()
                profile = _safe_avd_name(body.get("profile", "medium_phone"))
                tools = discover_tools()
                cli = tools.get("android_cli")
                if not cli:
                    self._send_json({"error": "Android CLI (`android`) no está disponible."}, 400)
                    return
                job = _start_emu_job("create", profile, [cli, "emulator", "create", profile], timeout=300, env=_build_android_env(tools))
                self._send_json({"job": job}, 202)
                return

            if path == "/api/emulator/start":
                if _has_running_emu_job():
                    self._send_json({"error": "Ya hay una operación del emulador en curso. Espera a que termine."}, 409)
                    return
                body = self._read_json_body()
                device = _safe_avd_name(body.get("device", ""))
                cold = bool(body.get("cold", False))
                headless = bool(body.get("headless", False))
                no_boot_anim = bool(body.get("no_boot_anim", True))
                gpu = (body.get("gpu") or "swiftshader_indirect").strip()
                if gpu not in ALLOWED_GPU_MODES:
                    gpu = "swiftshader_indirect"
                tools = discover_tools()
                if tools.get("emulator"):
                    job = _start_direct_emulator_job(device, tools, gpu, cold, headless, no_boot_anim)
                    self._send_json({"job": job}, 202)
                    return
                cli = tools.get("android_cli")
                if not cli:
                    self._send_json({"error": "Ni `emulator` ni `android` CLI están disponibles."}, 400)
                    return
                cmd = [cli, "emulator", "start"]
                if cold:
                    cmd.append("--cold")
                if headless:
                    cmd.append("--headless")
                cmd.append(device)
                job = _start_emu_job("start", device, cmd, timeout=300, env=_build_android_env(tools))
                self._send_json({"job": job}, 202)
                return

            if path == "/api/emulator/stop":
                body = self._read_json_body()
                device = (body.get("device") or "").strip()
                tools = discover_tools()
                cli = tools.get("android_cli")
                adb = tools.get("adb")
                if device and not re.fullmatch(r"[A-Za-z0-9._:-]+", device):
                    self._send_json({"error": "Identificador de emulador no válido."}, 400)
                    return
                if adb and device.startswith("emulator-"):
                    job = _start_emu_job("stop", device, [adb, "-s", device, "emu", "kill"], timeout=60, env=_build_android_env(tools))
                    self._send_json({"job": job}, 202)
                    return
                if not cli:
                    self._send_json({"error": "Android CLI (`android`) no está disponible."}, 400)
                    return
                cmd = [cli, "emulator", "stop"] + ([device] if device else [])
                job = _start_emu_job("stop", device or "active", cmd, timeout=60, env=_build_android_env(tools))
                self._send_json({"job": job}, 202)
                return

            if path == "/api/emulator/remove":
                if _has_running_emu_job():
                    self._send_json({"error": "Ya hay una operación del emulador en curso. Espera a que termine."}, 409)
                    return
                body = self._read_json_body()
                device = _safe_avd_name(body.get("device", ""))
                tools = discover_tools()
                cli = tools.get("android_cli")
                if not cli:
                    self._send_json({"error": "Android CLI (`android`) no está disponible."}, 400)
                    return
                job = _start_emu_job("remove", device, [cli, "emulator", "remove", device], timeout=60, env=_build_android_env(tools))
                self._send_json({"job": job}, 202)
                return

            if path == "/api/emulator/keyevent":
                body = self._read_json_body()
                serial = (body.get("serial") or "").strip()
                key = (body.get("key") or "").strip()
                if not serial or not re.fullmatch(r"[A-Za-z0-9._:-]+", serial):
                    self._send_json({"error": "Serial no válido."}, 400)
                    return
                if key not in ALLOWED_KEYEVENTS:
                    self._send_json({"error": "Tecla no permitida."}, 400)
                    return
                adb = discover_tools().get("adb")
                if not adb:
                    self._send_json({"error": "adb no disponible."}, 400)
                    return
                code, out, err = run_cmd([adb, "-s", serial, "shell", "input", "keyevent", key], timeout=10)
                self._send_json({"ok": code == 0, "output": (out + "\n" + err).strip()}, 200 if code == 0 else 500)
                return

            if path == "/api/install":
                body = self._read_json_body()
                apk_id = body.get("id", "")
                serial = body.get("serial", "").strip()
                launch = bool(body.get("launch", True))
                with CACHE_LOCK:
                    entry = APK_CACHE.get(apk_id)
                if not entry:
                    self._send_json({"error": "APK no cargado."}, 404)
                    return
                tools = discover_tools()
                adb = tools.get("adb")
                if not adb:
                    self._send_json({"error": "adb no está disponible."}, 400)
                    return
                if serial and not re.fullmatch(r"[A-Za-z0-9._:-]+", serial):
                    self._send_json({"error": "Serial no válido."}, 400)
                    return
                cmd = [adb]
                if serial:
                    cmd += ["-s", serial]
                cmd += ["install", "-r", "-t", str(entry["path"])]
                code, out, err = run_cmd(cmd, timeout=120)
                launch_out = ""
                if code == 0 and launch:
                    pkg = entry["data"]["app"]["package_name"]
                    act = entry["data"]["app"]["launchable_activity"]
                    if pkg and act:
                        comp = act if "/" in act else f"{pkg}/{act}"
                        lcmd = [adb] + (["-s", serial] if serial else []) + ["shell", "am", "start", "-n", comp]
                        _, lo, le = run_cmd(lcmd, timeout=20)
                        launch_out = (lo + "\n" + le).strip()
                self._send_json({
                    "ok": code == 0,
                    "output": (out + "\n" + err).strip(),
                    "launch_output": launch_out,
                }, 200 if code == 0 else 500)
                return

            self._send_json({"error": "Endpoint no encontrado."}, 404)
        except Exception as exc:
            self._send_json({"error": str(exc)}, 500)


def main() -> None:
    port = int(os.environ.get("APK_LAB_PORT", "8787"))
    host = "127.0.0.1"
    url = f"http://{host}:{port}"
    no_browser = "--no-browser" in sys.argv

    server = ThreadingHTTPServer((host, port), ApkLabHandler)
    print(f"APK Lab escuchando en {url}")
    print("Presiona Ctrl+C para detener el servidor.")
    if not no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDeteniendo APK Lab...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
