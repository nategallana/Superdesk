"""
Superdesk - a personal remote desktop tool (no time limits).

Features
  * Remote screen view + full mouse/keyboard control
  * File transfer both ways + remote file browser (download / upload)
  * End-to-end AES-256-GCM encryption, key derived from the access password
  * Optional: auto-start hosting with Windows (for unattended access)

One .exe does both jobs:
  - "This PC" panel   -> let another PC control this one (host)
  - "Connect" panel   -> control another PC (viewer)
"""

import base64
import ctypes
import ctypes.wintypes as wt
import hashlib
import io
import json
import os
import queue
import re
import secrets
import socket
import string
import struct
import sys
import threading
import time
import zlib

# Make coordinates match real pixels on high-DPI screens (must run before Tk).
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import mss
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from PIL import Image, ImageDraw, ImageOps, ImageTk
from pynput.keyboard import Controller as KeyController
from pynput.keyboard import Key, KeyCode
from pynput.mouse import Button
from pynput.mouse import Controller as MouseController

APP_NAME = "Superdesk"
VERSION = "1.0"
DEFAULT_PORT = 7171  # 7070 is used by AnyDesk
DISCOVERY_PORT = 7172
MAGIC = b"SDSK1"
CHUNK = 256 * 1024

# Message types
M_AUTH, M_AUTH_OK, M_FRAME = 1, 2, 3
M_MOUSE_MOVE, M_MOUSE_BTN, M_SCROLL, M_KEY = 4, 5, 6, 7
M_FILE_START, M_FILE_CHUNK, M_FILE_END, M_FILE_ERR = 8, 9, 10, 11
M_SETTINGS, M_LIST, M_LIST_RESULT, M_GET, M_BYE, M_CLIPBOARD = 12, 13, 14, 15, 16, 17

CONFIG_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), APP_NAME)
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")
RECEIVE_DIR = os.path.join(os.path.expanduser("~"), "Downloads", "Superdesk Received")

QUALITY_PRESETS = {
    "Low (fast)": {"q": 35, "fps": 12, "maxw": 1280},
    "Medium": {"q": 55, "fps": 18, "maxw": 1600},
    "High": {"q": 75, "fps": 24, "maxw": 1920},
    "Best": {"q": 90, "fps": 30, "maxw": 3840},
}


# --------------------------------------------------------------------------- #
# Utilities
# --------------------------------------------------------------------------- #
def load_config():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_config(cfg):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)


def random_password(n=8):
    alphabet = string.ascii_letters + string.digits
    alphabet = "".join(c for c in alphabet if c not in "0O1lI")
    return "".join(secrets.choice(alphabet) for _ in range(n))


def local_ips():
    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ips.append(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips or ["127.0.0.1"]


def human_size(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def unique_path(path):
    if not os.path.exists(path):
        return path
    base, ext = os.path.splitext(path)
    i = 1
    while os.path.exists(f"{base} ({i}){ext}"):
        i += 1
    return f"{base} ({i}){ext}"


def safe_name(name):
    name = os.path.basename(name.replace("\\", "/"))
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    return name or "file"


def derive_key(password, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200_000)
    return kdf.derive(password.encode("utf-8"))


def new_mss():
    return mss.MSS() if hasattr(mss, "MSS") else mss.mss()


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed")
        buf.extend(chunk)
    return bytes(buf)


def enable_keepalive(sock):
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "SIO_KEEPALIVE_VALS"):
            sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 10_000, 3_000))
    except Exception:
        pass


# Native Windows Explorer Drag & Drop (WM_DROPFILES via comctl32 SetWindowSubclass)
_DROP_HOOKS = {}
_WM_DROPFILES = 0x0233
_WM_NCDESTROY = 0x0082
_WM_COPYDATA = 0x004A
_WM_COPYGLOBALDATA = 0x0049
_MSGFLT_ALLOW = 1

try:
    _LRESULT = ctypes.c_ssize_t
    _UINT_PTR = ctypes.c_size_t
    _DWORD_PTR = ctypes.c_size_t
    _SUBCLASSPROC = ctypes.WINFUNCTYPE(
        _LRESULT, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM, _UINT_PTR, _DWORD_PTR
    )
    _user32 = ctypes.windll.user32
    _shell32 = ctypes.windll.shell32
    _comctl32 = ctypes.windll.comctl32
    _comctl32.SetWindowSubclass.argtypes = [wt.HWND, _SUBCLASSPROC, _UINT_PTR, _DWORD_PTR]
    _comctl32.SetWindowSubclass.restype = wt.BOOL
    _comctl32.RemoveWindowSubclass.argtypes = [wt.HWND, _SUBCLASSPROC, _UINT_PTR]
    _comctl32.RemoveWindowSubclass.restype = wt.BOOL
    _comctl32.DefSubclassProc.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
    _comctl32.DefSubclassProc.restype = _LRESULT
    _shell32.DragAcceptFiles.argtypes = [wt.HWND, wt.BOOL]
    _shell32.DragAcceptFiles.restype = None
    _shell32.DragQueryFileW.argtypes = [wt.HANDLE, wt.UINT, wt.LPWSTR, wt.UINT]
    _shell32.DragQueryFileW.restype = wt.UINT
    _shell32.DragFinish.argtypes = [wt.HANDLE]
    _shell32.DragFinish.restype = None
    _user32.GetParent.argtypes = [wt.HWND]
    _user32.GetParent.restype = wt.HWND
    if hasattr(_user32, "ChangeWindowMessageFilterEx"):
        _user32.ChangeWindowMessageFilterEx.argtypes = [wt.HWND, wt.UINT, wt.DWORD, ctypes.c_void_p]
        _user32.ChangeWindowMessageFilterEx.restype = wt.BOOL
except Exception:
    _SUBCLASSPROC = None


def enable_file_drop(win, ui_call, on_drop):
    """Enable native Windows Explorer drag-and-drop onto a Tk/Toplevel window."""
    if _SUBCLASSPROC is None:
        return
    try:
        win.update_idletasks()
        inner = win.winfo_id()
        hwnd = _user32.GetParent(inner) or inner
        if not hwnd or hwnd in _DROP_HOOKS:
            return

        def proc(h, msg, wparam, lparam, uid, ref):
            if msg == _WM_DROPFILES:
                hdrop = wt.HANDLE(wparam)
                paths = []
                try:
                    count = _shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0)
                    for i in range(count):
                        n = _shell32.DragQueryFileW(hdrop, i, None, 0)
                        buf = ctypes.create_unicode_buffer(n + 1)
                        _shell32.DragQueryFileW(hdrop, i, buf, n + 1)
                        if buf.value:
                            paths.append(buf.value)
                finally:
                    _shell32.DragFinish(hdrop)
                if paths:
                    ui_call(lambda p=paths: on_drop(p))
                return 0
            if msg == _WM_NCDESTROY:
                hook = _DROP_HOOKS.pop(h, None)
                if hook is not None:
                    _comctl32.RemoveWindowSubclass(h, hook, uid)
            return _comctl32.DefSubclassProc(h, msg, wparam, lparam)

        cproc = _SUBCLASSPROC(proc)
        if _comctl32.SetWindowSubclass(hwnd, cproc, 1, 0):
            _DROP_HOOKS[hwnd] = cproc
            _shell32.DragAcceptFiles(hwnd, True)
            if hasattr(_user32, "ChangeWindowMessageFilterEx"):
                for m in (_WM_DROPFILES, _WM_COPYDATA, _WM_COPYGLOBALDATA):
                    _user32.ChangeWindowMessageFilterEx(hwnd, m, _MSGFLT_ALLOW, None)
    except Exception:
        pass


# Native Windows Clipboard sync (text, images, and copied files)
_CLIP_LOCK = threading.Lock()
_CF_DIB = 8
_CF_UNICODETEXT = 13
_CF_HDROP = 15
_GMEM_MOVEABLE = 0x0002
_MAX_CLIP_TEXT = 4 * 1024 * 1024
_MAX_CLIP_IMG = 12 * 1024 * 1024

try:
    _kernel32 = ctypes.windll.kernel32
    _user32.OpenClipboard.argtypes = [wt.HWND]
    _user32.OpenClipboard.restype = wt.BOOL
    _user32.CloseClipboard.argtypes = []
    _user32.CloseClipboard.restype = wt.BOOL
    _user32.EmptyClipboard.argtypes = []
    _user32.EmptyClipboard.restype = wt.BOOL
    _user32.IsClipboardFormatAvailable.argtypes = [wt.UINT]
    _user32.IsClipboardFormatAvailable.restype = wt.BOOL
    _user32.GetClipboardData.argtypes = [wt.UINT]
    _user32.GetClipboardData.restype = wt.HANDLE
    _user32.SetClipboardData.argtypes = [wt.UINT, wt.HANDLE]
    _user32.SetClipboardData.restype = wt.HANDLE
    _user32.GetClipboardSequenceNumber.argtypes = []
    _user32.GetClipboardSequenceNumber.restype = wt.DWORD
    _kernel32.GlobalAlloc.argtypes = [wt.UINT, ctypes.c_size_t]
    _kernel32.GlobalAlloc.restype = wt.HANDLE
    _kernel32.GlobalLock.argtypes = [wt.HANDLE]
    _kernel32.GlobalLock.restype = ctypes.c_void_p
    _kernel32.GlobalUnlock.argtypes = [wt.HANDLE]
    _kernel32.GlobalUnlock.restype = wt.BOOL
    _kernel32.GlobalFree.argtypes = [wt.HANDLE]
    _kernel32.GlobalFree.restype = wt.HANDLE
    _kernel32.GlobalSize.argtypes = [wt.HANDLE]
    _kernel32.GlobalSize.restype = ctypes.c_size_t
    _CLIP_OK = True
except Exception:
    _CLIP_OK = False


def get_clipboard_seq():
    if not _CLIP_OK:
        return 0
    try:
        return int(_user32.GetClipboardSequenceNumber())
    except Exception:
        return 0


def _open_clipboard():
    for _ in range(5):
        if _user32.OpenClipboard(None):
            return True
        time.sleep(0.02)
    return False


def _set_clipboard_bytes(fmt, data):
    if not _CLIP_OK or not _open_clipboard():
        return False
    try:
        _user32.EmptyClipboard()
        h = _kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(data))
        if not h:
            return False
        ptr = _kernel32.GlobalLock(h)
        if not ptr:
            _kernel32.GlobalFree(h)
            return False
        try:
            ctypes.memmove(ptr, data, len(data))
        finally:
            _kernel32.GlobalUnlock(h)
        if not _user32.SetClipboardData(fmt, h):
            _kernel32.GlobalFree(h)
            return False
        return True
    finally:
        _user32.CloseClipboard()


def get_clipboard_text():
    if not _CLIP_OK or not _user32.IsClipboardFormatAvailable(_CF_UNICODETEXT):
        return None
    if not _open_clipboard():
        return None
    try:
        h = _user32.GetClipboardData(_CF_UNICODETEXT)
        if not h:
            return None
        size = _kernel32.GlobalSize(h)
        if size and size > _MAX_CLIP_TEXT * 2:
            return None
        ptr = _kernel32.GlobalLock(h)
        if not ptr:
            return None
        try:
            return ctypes.wstring_at(ptr)
        finally:
            _kernel32.GlobalUnlock(h)
    finally:
        _user32.CloseClipboard()


def set_clipboard_text(text):
    return _set_clipboard_bytes(_CF_UNICODETEXT, (text + "\x00").encode("utf-16-le"))


def get_clipboard_image_png():
    if not _CLIP_OK or not _user32.IsClipboardFormatAvailable(_CF_DIB):
        return None
    if not _open_clipboard():
        return None
    try:
        h = _user32.GetClipboardData(_CF_DIB)
        if not h:
            return None
        size = _kernel32.GlobalSize(h)
        if not size or size > 32 * 1024 * 1024:
            return None
        ptr = _kernel32.GlobalLock(h)
        if not ptr:
            return None
        try:
            dib = ctypes.string_at(ptr, size)
        finally:
            _kernel32.GlobalUnlock(h)
    finally:
        _user32.CloseClipboard()
    try:
        hdr_size = struct.unpack_from("<I", dib, 0)[0]
        bpp = struct.unpack_from("<H", dib, 14)[0] if len(dib) >= 16 else 24
        bi_comp = struct.unpack_from("<I", dib, 16)[0] if len(dib) >= 20 else 0
        clr_used = struct.unpack_from("<I", dib, 32)[0] if len(dib) >= 36 else 0
        extra_masks = 12 if (hdr_size == 40 and bi_comp == 3) else 0
        palette = (clr_used or (1 << bpp if bpp <= 8 else 0)) * 4
        off = 14 + hdr_size + extra_masks + palette
        bmp = struct.pack("<2sIHHI", b"BM", 14 + len(dib), 0, 0, off) + dib
        img = Image.open(io.BytesIO(bmp))
        out = io.BytesIO()
        img.save(out, "PNG")
        png = out.getvalue()
        return png if len(png) <= _MAX_CLIP_IMG else None
    except Exception:
        return None


def set_clipboard_image_png(png_bytes):
    try:
        img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
        buf = io.BytesIO()
        img.save(buf, "BMP")
        return _set_clipboard_bytes(_CF_DIB, buf.getvalue()[14:])
    except Exception:
        return False


def get_clipboard_files():
    if not _CLIP_OK or not _user32.IsClipboardFormatAvailable(_CF_HDROP):
        return None
    if not _open_clipboard():
        return None
    try:
        h = _user32.GetClipboardData(_CF_HDROP)
        if not h:
            return None
        count = _shell32.DragQueryFileW(h, 0xFFFFFFFF, None, 0)
        paths = []
        for i in range(count):
            n = _shell32.DragQueryFileW(h, i, None, 0)
            buf = ctypes.create_unicode_buffer(n + 1)
            _shell32.DragQueryFileW(h, i, buf, n + 1)
            if buf.value:
                paths.append(buf.value)
        return paths or None
    finally:
        _user32.CloseClipboard()


def set_clipboard_files(paths):
    if not paths:
        return False
    # DROPFILES struct (20 bytes): pFiles=20, pt=(0,0), fNC=0, fWide=1
    header = struct.pack("<IiiII", 20, 0, 0, 0, 1)
    body = ("\x00".join(paths) + "\x00\x00").encode("utf-16-le")
    return _set_clipboard_bytes(_CF_HDROP, header + body)


def read_clipboard_payload():
    """Read current clipboard text or image as a wire payload (skipping CF_HDROP files)."""
    with _CLIP_LOCK:
        if _CLIP_OK and _user32.IsClipboardFormatAvailable(_CF_HDROP):
            return None
        text = get_clipboard_text()
        if text is not None:
            data = text.encode("utf-8")
            if len(data) <= _MAX_CLIP_TEXT:
                return b"T" + data
            return None
        png = get_clipboard_image_png()
        if png is not None:
            return b"I" + png
        return None


def apply_clipboard_payload(payload):
    """Write an incoming M_CLIPBOARD payload to the local Windows clipboard and return new seq."""
    if not payload:
        return get_clipboard_seq()
    kind, body = payload[:1], payload[1:]
    with _CLIP_LOCK:
        if kind == b"T":
            try:
                set_clipboard_text(body.decode("utf-8"))
            except Exception:
                pass
        elif kind == b"I":
            set_clipboard_image_png(body)
        return get_clipboard_seq()


def exe_command():
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    pyw = sys.executable.replace("python.exe", "pythonw.exe")
    return f'"{pyw}" "{os.path.abspath(__file__)}"'


def set_run_at_startup(enabled):
    import winreg
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                         r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE)
    try:
        if enabled:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, exe_command() + " --startup")
        else:
            try:
                winreg.DeleteValue(key, APP_NAME)
            except FileNotFoundError:
                pass
    finally:
        winreg.CloseKey(key)


# --------------------------------------------------------------------------- #
# Encrypted connection
# --------------------------------------------------------------------------- #
class SecureConn:
    """Length-prefixed AES-GCM messages with per-direction counter nonces."""

    def __init__(self, sock, key, is_host):
        self.sock = sock
        self.aes = AESGCM(key)
        self.tx_prefix = b"HOST" if is_host else b"VIEW"
        self.rx_prefix = b"VIEW" if is_host else b"HOST"
        self.tx_ctr = 0
        self.rx_ctr = 0
        self.lock = threading.Lock()
        self.closed = False

    def send(self, mtype, payload=b""):
        if self.closed:
            raise ConnectionError("closed")
        with self.lock:
            nonce = self.tx_prefix + struct.pack(">Q", self.tx_ctr)
            self.tx_ctr += 1
            ct = self.aes.encrypt(nonce, bytes([mtype]) + payload, None)
            self.sock.sendall(struct.pack(">I", len(ct)) + ct)

    def send_json(self, mtype, obj):
        self.send(mtype, json.dumps(obj).encode("utf-8"))

    def recv(self):
        n = struct.unpack(">I", recv_exact(self.sock, 4))[0]
        if n > 64 * 1024 * 1024:
            raise ConnectionError("Message too large")
        ct = recv_exact(self.sock, n)
        nonce = self.rx_prefix + struct.pack(">Q", self.rx_ctr)
        self.rx_ctr += 1
        pt = self.aes.decrypt(nonce, ct, None)
        return pt[0], pt[1:]

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# File transfer helpers (shared by host and viewer)
# --------------------------------------------------------------------------- #
class Transfers:
    """Tracks progress of all transfers for display."""

    def __init__(self):
        self.lock = threading.Lock()
        self.items = {}  # id -> dict(name, done, total, dir)
        self.last_message = ""

    def update(self, fid, name, done, total, direction):
        with self.lock:
            self.items[fid] = {"name": name, "done": done, "total": total, "dir": direction}

    def finish(self, fid, message):
        with self.lock:
            self.items.pop(fid, None)
            self.last_message = message

    def summary(self):
        with self.lock:
            if not self.items:
                return self.last_message
            parts = []
            for it in self.items.values():
                pct = 100 * it["done"] / it["total"] if it["total"] else 100
                arrow = "↑" if it["dir"] == "up" else "↓"
                parts.append(f"{arrow} {it['name']} {pct:.0f}%")
            return "   ".join(parts)


class FileReceiver:
    def __init__(self, transfers):
        self.transfers = transfers
        self.open = {}  # fid -> [fh, part_path, final_path, size, received, name]
        self.meta = {}  # fid -> optional metadata dict

    def start(self, info, target_path=None):
        fid = int(info["id"])
        name = safe_name(info["name"])
        base_dir = None
        first_part = None
        if target_path:
            final = target_path
        else:
            dest_dir = info.get("dest_dir")
            if not dest_dir or not os.path.isdir(dest_dir):
                dest_dir = RECEIVE_DIR
            base_dir = dest_dir
            rel_dir = info.get("rel_dir")
            if rel_dir:
                parts = [safe_name(p) for p in str(rel_dir).replace("\\", "/").split("/")
                         if p and p not in (".", "..")]
                if parts:
                    first_part = parts[0]
                    dest_dir = os.path.join(dest_dir, *parts)
            os.makedirs(dest_dir, exist_ok=True)
            final = unique_path(os.path.join(dest_dir, name))
        part = final + ".sdpart"
        fh = open(part, "wb")
        self.open[fid] = [fh, part, final, int(info["size"]), 0, name]
        if "paste_batch" in info:
            root_path = os.path.join(base_dir, first_part) if (base_dir and first_part) else final
            self.meta[fid] = {"paste_batch": info["paste_batch"], "root": root_path}
        self.transfers.update(fid, name, 0, int(info["size"]), "down")

    def chunk(self, payload):
        fid = struct.unpack(">I", payload[:4])[0]
        entry = self.open.get(fid)
        if not entry:
            return
        entry[0].write(payload[4:])
        entry[4] += len(payload) - 4
        self.transfers.update(fid, entry[5], entry[4], entry[3], "down")

    def end(self, info):
        fid = int(info["id"])
        entry = self.open.pop(fid, None)
        if not entry:
            return None
        entry[0].close()
        final = entry[2]
        if os.path.exists(final):
            os.remove(final)
        os.replace(entry[1], final)
        self.transfers.finish(fid, f"Received: {final}")
        return final

    def abort(self, fid, reason="aborted"):
        self.meta.pop(fid, None)
        entry = self.open.pop(fid, None)
        if entry:
            entry[0].close()
            try:
                os.remove(entry[1])
            except Exception:
                pass
            self.transfers.finish(fid, f"Transfer failed: {entry[5]} ({reason})")

    def abort_all(self):
        for fid in list(self.open):
            self.abort(fid, "disconnected")


def send_file(conn, path, transfers, fid=None, extra=None):
    """Blocking: stream a local file over the connection."""
    fid = fid if fid is not None else secrets.randbits(31)
    name = os.path.basename(path)
    try:
        size = os.path.getsize(path)
        info = {"id": fid, "name": name, "size": size}
        if extra:
            info.update(extra)
        with open(path, "rb") as f:
            conn.send_json(M_FILE_START, info)
            done = 0
            header = struct.pack(">I", fid)
            while True:
                data = f.read(CHUNK)
                if not data:
                    break
                conn.send(M_FILE_CHUNK, header + data)
                done += len(data)
                transfers.update(fid, name, done, size, "up")
        conn.send_json(M_FILE_END, {"id": fid})
        transfers.finish(fid, f"Sent: {name}")
    except Exception as e:
        transfers.finish(fid, f"Send failed: {name} ({e})")
        try:
            conn.send_json(M_FILE_ERR, {"id": fid, "error": str(e)})
        except Exception:
            pass


def collect_drop_files(paths):
    """Expand dropped file/folder paths into (local_path, rel_dir) pairs."""
    items = []
    for raw in paths:
        if os.path.isfile(raw):
            items.append((raw, ""))
        elif os.path.isdir(raw):
            norm = os.path.normpath(raw)
            root_name = safe_name(os.path.basename(norm))
            for dirpath, _, filenames in os.walk(norm):
                rel = os.path.relpath(dirpath, norm)
                rel_dir = root_name if rel == "." else os.path.join(root_name, rel)
                for fn in filenames:
                    items.append((os.path.join(dirpath, fn), rel_dir))
    return items


def send_files_batch(conn, items, transfers, dest_dir=None, on_done=None, paste_batch=None):
    """Send a list of (path, rel_dir) pairs sequentially over a connection."""
    for path, rel_dir in items:
        if conn.closed:
            break
        extra = {}
        if dest_dir:
            extra["dest_dir"] = dest_dir
        if rel_dir:
            extra["rel_dir"] = rel_dir
        if paste_batch:
            extra["paste_batch"] = paste_batch
        send_file(conn, path, transfers, extra=extra or None)
    if on_done:
        on_done()


def list_directory(path):
    if not path:
        drives = [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
        return {"path": "", "entries": [{"name": d, "dir": True, "size": 0} for d in drives]}
    try:
        path = os.path.abspath(path)
        entries = []
        with os.scandir(path) as it:
            for e in it:
                try:
                    is_dir = e.is_dir()
                    size = 0 if is_dir else e.stat().st_size
                    entries.append({"name": e.name, "dir": is_dir, "size": size})
                except OSError:
                    continue
        entries.sort(key=lambda x: (not x["dir"], x["name"].lower()))
        return {"path": path, "entries": entries}
    except Exception as e:
        return {"path": path, "entries": [], "error": str(e)}


# --------------------------------------------------------------------------- #
# Host (the PC being controlled)
# --------------------------------------------------------------------------- #
class HostServer:
    def __init__(self, port, password, ui_call, on_status):
        self.port = port
        self.password = password
        self.ui_call = ui_call
        self.on_status = on_status
        self.srv = None
        self.running = False
        self.conn = None
        self.peer = None
        self._conn_lock = threading.Lock()
        self.settings = dict(QUALITY_PRESETS["Medium"])
        self.transfers = Transfers()
        self.mouse = MouseController()
        self.keyboard = KeyController()
        self.pressed_keys = set()
        self.mon = None
        self.clip_seq = get_clipboard_seq()
        self.paste_batches = {}

    def status(self, text):
        self.ui_call(lambda: self.on_status(text))

    def start(self):
        # Try the configured port, then the next few if it's taken (e.g. by AnyDesk on 7070).
        last_err = None
        for port in range(self.port, self.port + 20):
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                srv.bind(("0.0.0.0", port))
            except OSError as e:
                srv.close()
                last_err = e
                continue
            self.srv, self.port = srv, port
            break
        else:
            raise last_err
        self.srv.listen(4)
        self.running = True
        threading.Thread(target=self._accept_loop, daemon=True).start()
        threading.Thread(target=self._beacon_loop, daemon=True).start()
        self.status(f"Waiting for connection on port {self.port}…")

    def _beacon_loop(self):
        payload = json.dumps({"app": APP_NAME, "name": socket.gethostname(), "port": self.port}).encode("utf-8")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            while self.running:
                try:
                    sock.sendto(payload, ("255.255.255.255", DISCOVERY_PORT))
                except OSError:
                    pass
                for _ in range(20):
                    if not self.running:
                        break
                    time.sleep(0.1)
        finally:
            sock.close()

    def stop(self):
        self.running = False
        self.disconnect()
        try:
            self.srv.close()
        except Exception:
            pass

    def disconnect(self):
        with self._conn_lock:
            conn = self.conn
        if conn:
            try:
                conn.send(M_BYE)
            except Exception:
                pass
            conn.close()

    def _accept_loop(self):
        while self.running:
            try:
                sock, addr = self.srv.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(sock, addr), daemon=True).start()

    def _handshake(self, sock):
        sock.settimeout(15)
        salt = secrets.token_bytes(16)
        sock.sendall(MAGIC + salt)
        conn = SecureConn(sock, derive_key(self.password, salt), is_host=True)
        try:
            mtype, payload = conn.recv()
            if mtype != M_AUTH or payload != b"SUPERDESK-HELLO":
                raise InvalidTag()
        except InvalidTag:
            time.sleep(1.5)  # slow down password guessing
            try:
                sock.sendall(b"DENY")
            except Exception:
                pass
            raise PermissionError("Wrong password")
        with new_mss() as sct:
            m = sct.monitors[1]
            self.mon = {"left": m["left"], "top": m["top"], "width": m["width"], "height": m["height"]}
        conn.send_json(M_AUTH_OK, {"name": socket.gethostname(), "w": self.mon["width"],
                                   "h": self.mon["height"], "version": VERSION})
        sock.settimeout(None)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        enable_keepalive(sock)
        return conn

    def _handle(self, sock, addr):
        try:
            conn = self._handshake(sock)
        except Exception as e:
            if self.conn is None:
                self.status(f"Rejected {addr[0]}: {e}")
            try:
                sock.close()
            except Exception:
                pass
            time.sleep(2)
            if self.running and self.conn is None:
                self.status(f"Waiting for connection on port {self.port}…")
            return

        with self._conn_lock:
            old = self.conn
            self.conn, self.peer = conn, addr[0]
        if old is not None:
            try:
                old.send(M_BYE)
            except Exception:
                pass
            old.close()

        self.status(f"● Connected: {addr[0]} is controlling this PC")
        receiver = FileReceiver(self.transfers)
        self.clip_seq = get_clipboard_seq()
        threading.Thread(target=self._frame_loop, args=(conn,), daemon=True).start()
        threading.Thread(target=self._clipboard_loop, args=(conn,), daemon=True).start()
        try:
            while True:
                mtype, payload = conn.recv()
                if mtype == M_BYE:
                    break
                self._dispatch(conn, receiver, mtype, payload)
        except Exception:
            pass
        finally:
            conn.close()
            receiver.abort_all()
            is_current = False
            with self._conn_lock:
                if self.conn is conn:
                    self.conn, self.peer = None, None
                    is_current = True
            if is_current:
                self._release_all_keys()
                if self.running:
                    self.status(f"Viewer disconnected. Waiting on port {self.port}…")

    def _placeholder_frame(self, text):
        from PIL import ImageDraw
        img = Image.new("RGB", (960, 540), (30, 30, 30))
        ImageDraw.Draw(img).text((40, 250), text, fill=(230, 230, 230))
        buf = io.BytesIO()
        img.save(buf, "JPEG", quality=70)
        return buf.getvalue()

    def _frame_loop(self, conn):
        last_crc, last_sent = None, 0
        sct, fail_shown = None, False
        try:
            while not conn.closed:
                t0 = time.time()
                s = self.settings
                try:
                    if sct is None:
                        sct = new_mss()
                    shot = sct.grab(self.mon)
                except Exception:
                    # Capture can fail on the lock screen / UAC secure desktop. Keep the session alive.
                    try:
                        sct.close()
                    except Exception:
                        pass
                    sct = None
                    if not fail_shown:
                        conn.send(M_FRAME, self._placeholder_frame(
                            "Remote screen is unavailable (locked screen or admin prompt). Retrying..."))
                        fail_shown = True
                    last_crc = None
                    time.sleep(1)
                    continue
                fail_shown = False
                raw = shot.bgra
                crc = zlib.crc32(raw)
                if crc != last_crc or t0 - last_sent > 2:
                    img = Image.frombytes("RGB", shot.size, raw, "raw", "BGRX")
                    if img.width > s["maxw"]:
                        h = int(img.height * s["maxw"] / img.width)
                        img = img.resize((s["maxw"], h), Image.BILINEAR)
                    buf = io.BytesIO()
                    img.save(buf, "JPEG", quality=s["q"])
                    conn.send(M_FRAME, buf.getvalue())
                    last_crc, last_sent = crc, t0
                delay = 1.0 / s["fps"] - (time.time() - t0)
                if delay > 0:
                    time.sleep(delay)
        except Exception:
            conn.close()
        finally:
            if sct is not None:
                try:
                    sct.close()
                except Exception:
                    pass

    def _clipboard_loop(self, conn):
        while not conn.closed and self.running:
            time.sleep(0.3)
            if conn.closed:
                break
            seq = get_clipboard_seq()
            if seq == self.clip_seq:
                continue
            self.clip_seq = seq
            payload = read_clipboard_payload()
            if payload:
                try:
                    conn.send(M_CLIPBOARD, payload)
                except Exception:
                    break

    def _trigger_paste(self):
        try:
            ctrl_held = (Key.ctrl_l in self.pressed_keys or Key.ctrl_r in self.pressed_keys
                         or Key.ctrl in self.pressed_keys)
            v_key = KeyCode.from_char("v")
            if ctrl_held:
                self.keyboard.tap(v_key)
            else:
                with self.keyboard.pressed(Key.ctrl):
                    self.keyboard.tap(v_key)
        except Exception:
            pass

    def _to_screen(self, nx, ny):
        m = self.mon
        x = m["left"] + min(max(nx, 0.0), 1.0) * (m["width"] - 1)
        y = m["top"] + min(max(ny, 0.0), 1.0) * (m["height"] - 1)
        return int(x), int(y)

    @staticmethod
    def _resolve_key(k):
        if "c" in k:
            return KeyCode.from_char(k["c"])
        if "s" in k:
            return getattr(Key, k["s"], None)
        return None

    def _release_all_keys(self):
        for key in list(self.pressed_keys):
            try:
                self.keyboard.release(key)
            except Exception:
                pass
        self.pressed_keys.clear()

    def _dispatch(self, conn, receiver, mtype, payload):
        if mtype == M_MOUSE_MOVE:
            d = json.loads(payload)
            self.mouse.position = self._to_screen(d["x"], d["y"])
        elif mtype == M_MOUSE_BTN:
            d = json.loads(payload)
            self.mouse.position = self._to_screen(d["x"], d["y"])
            btn = {1: Button.left, 2: Button.middle, 3: Button.right}.get(d["b"])
            if btn:
                (self.mouse.press if d["down"] else self.mouse.release)(btn)
        elif mtype == M_SCROLL:
            d = json.loads(payload)
            self.mouse.scroll(d.get("dx", 0), d.get("dy", 0))
        elif mtype == M_KEY:
            d = json.loads(payload)
            key = self._resolve_key(d["k"])
            if key is None:
                return
            try:
                if d["down"]:
                    self.keyboard.press(key)
                    self.pressed_keys.add(key)
                else:
                    self.keyboard.release(key)
                    self.pressed_keys.discard(key)
            except Exception:
                pass
        elif mtype == M_SETTINGS:
            d = json.loads(payload)
            self.settings = {"q": int(d["q"]), "fps": max(1, int(d["fps"])), "maxw": int(d["maxw"])}
        elif mtype == M_FILE_START:
            receiver.start(json.loads(payload))
        elif mtype == M_FILE_CHUNK:
            receiver.chunk(payload)
        elif mtype == M_FILE_END:
            info = json.loads(payload)
            fid = int(info["id"])
            meta = receiver.meta.pop(fid, None)
            final = receiver.end(info)
            if final and meta and "paste_batch" in meta:
                pb = meta["paste_batch"]
                bid, total = pb["id"], int(pb["total"])
                batch = self.paste_batches.setdefault(bid, {"total": total, "done": 0, "roots": []})
                root_p = meta["root"]
                if root_p not in batch["roots"]:
                    batch["roots"].append(root_p)
                batch["done"] += 1
                if batch["done"] >= batch["total"]:
                    self.paste_batches.pop(bid, None)
                    with _CLIP_LOCK:
                        ok = set_clipboard_files(batch["roots"])
                        self.clip_seq = get_clipboard_seq()
                    if ok:
                        self._trigger_paste()
        elif mtype == M_FILE_ERR:
            fid = int(json.loads(payload)["id"])
            meta = receiver.meta.pop(fid, None)
            if meta and "paste_batch" in meta:
                self.paste_batches.pop(meta["paste_batch"]["id"], None)
            receiver.abort(fid, "sender error")
        elif mtype == M_CLIPBOARD:
            self.clip_seq = apply_clipboard_payload(payload)
        elif mtype == M_LIST:
            d = json.loads(payload)
            conn.send_json(M_LIST_RESULT, list_directory(d.get("path", "")))
        elif mtype == M_GET:
            d = json.loads(payload)
            path, req = d["path"], int(d["req"])
            threading.Thread(target=send_file, args=(conn, path, self.transfers),
                             kwargs={"fid": req, "extra": {"req": req}}, daemon=True).start()

    def send_file_to_viewer(self, path):
        with self._conn_lock:
            conn = self.conn
        if conn:
            threading.Thread(target=send_file, args=(conn, path, self.transfers), daemon=True).start()

    def send_items_to_viewer(self, items):
        with self._conn_lock:
            conn = self.conn
        if conn and items:
            threading.Thread(target=send_files_batch, args=(conn, items, self.transfers), daemon=True).start()
            return True
        return False


# --------------------------------------------------------------------------- #
# Viewer (the PC doing the controlling)
# --------------------------------------------------------------------------- #
SPECIAL_KEYS = {
    "Return": "enter", "KP_Enter": "enter", "BackSpace": "backspace", "Tab": "tab",
    "Escape": "esc", "Delete": "delete", "Insert": "insert", "Home": "home", "End": "end",
    "Prior": "page_up", "Next": "page_down", "Left": "left", "Right": "right", "Up": "up",
    "Down": "down", "Shift_L": "shift_l", "Shift_R": "shift_r", "Control_L": "ctrl_l",
    "Control_R": "ctrl_r", "Alt_L": "alt_l", "Alt_R": "alt_r", "Win_L": "cmd", "Win_R": "cmd_r",
    "Caps_Lock": "caps_lock", "Num_Lock": "num_lock", "Scroll_Lock": "scroll_lock",
    "Pause": "pause", "Print": "print_screen", "App": "menu", "space": "space",
    "KP_Home": "home", "KP_End": "end", "KP_Prior": "page_up", "KP_Next": "page_down",
    "KP_Left": "left", "KP_Right": "right", "KP_Up": "up", "KP_Down": "down",
    "KP_Insert": "insert", "KP_Delete": "delete",
}


def viewer_connect(host, port, password):
    sock = socket.create_connection((host, port), timeout=15)
    hello = recv_exact(sock, len(MAGIC) + 16)
    if not hello.startswith(MAGIC):
        sock.close()
        raise ConnectionError("That address is not a Superdesk host.")
    conn = SecureConn(sock, derive_key(password, hello[len(MAGIC):]), is_host=False)
    conn.send(M_AUTH, b"SUPERDESK-HELLO")
    try:
        mtype, payload = conn.recv()
    except (InvalidTag, ConnectionError, struct.error):
        sock.close()
        raise PermissionError("Wrong password (or connection refused by host).")
    if mtype != M_AUTH_OK:
        sock.close()
        raise ConnectionError("Unexpected reply from host.")
    sock.settimeout(None)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    enable_keepalive(sock)
    return conn, json.loads(payload)


class ViewerWindow:
    def __init__(self, app, conn, info, address):
        self.app = app
        self.conn = conn
        self.info = info
        self.transfers = Transfers()
        self.receiver = FileReceiver(self.transfers)
        self.pending_downloads = {}  # req id -> local path
        self.frame_lock = threading.Lock()
        self.new_frame = None
        self.photo = None
        self.disp = (0, 0, 1, 1)
        self.canvas_size = (1280, 720)
        self.held = {}  # keycode -> ident
        self.suppressed_keys = set()
        self.last_move = 0
        self.browser = None
        self.closed = False
        self.clip_seq = get_clipboard_seq()
        self.last_file_paste_seq = None

        self.address = address
        self.last_img = None
        name = app.display_name(address, info.get("name", address))
        self.win = tk.Toplevel(app.root, bg=BG)
        self.win.title(f"{name} - {APP_NAME}")
        self.win.geometry("1280x800")
        self.win.protocol("WM_DELETE_WINDOW", self.close)
        try:
            self.win.iconphoto(False, app.icon_small)
        except Exception:
            pass

        # --- AnyDesk-style session tab + toolbar ---
        top = tk.Frame(self.win, bg="white")
        top.pack(side=tk.TOP, fill=tk.X)
        tab = tk.Frame(top, bg="white")
        tab.pack(side=tk.LEFT, padx=(10, 18))
        tab_row = tk.Frame(tab, bg="white")
        tab_row.pack()
        self.tab_label = tk.Label(tab_row, text=f"🖥  {name}", bg="white", fg=TEXT,
                                  font=("Segoe UI", 10, "bold"), pady=10)
        self.tab_label.pack(side=tk.LEFT)
        FlatButton(tab_row, "✎", lambda: self.app.rename_desk(self.address, parent=self.win),
                   bg="white", fg=MUTED, hover="#EEEEEE", font=("Segoe UI", 10),
                   padx=5, pady=2).pack(side=tk.LEFT, padx=(4, 0))
        tk.Frame(tab, bg=RED, height=3).pack(fill=tk.X)
        for text, cmd in [("📁  File Manager", self.open_browser), ("⬆  Send Files", self.pick_and_send),
                          ("📂  Received", self.app.open_received), ("⛶  Fullscreen", self.toggle_fullscreen)]:
            FlatButton(top, text, cmd, bg="white", fg=TEXT, hover="#EEEEEE",
                       font=("Segoe UI", 10)).pack(side=tk.LEFT, padx=1, pady=6)
        tk.Label(top, text="Quality", bg="white", fg=MUTED, font=("Segoe UI", 9)).pack(side=tk.LEFT, padx=(14, 4))
        self.quality = tk.StringVar(value=app.cfg.get("quality", "Medium"))
        cb = ttk.Combobox(top, textvariable=self.quality, values=list(QUALITY_PRESETS),
                          state="readonly", width=11)
        cb.pack(side=tk.LEFT)
        cb.bind("<<ComboboxSelected>>", lambda e: self.on_quality())
        FlatButton(top, "✖  Disconnect", self.close).pack(side=tk.RIGHT, padx=10, pady=6)
        tk.Frame(self.win, bg=BORDER, height=1).pack(side=tk.TOP, fill=tk.X)

        sb = tk.Frame(self.win, bg="white")
        sb.pack(side=tk.BOTTOM, fill=tk.X)
        dot = tk.Canvas(sb, width=10, height=10, bg="white", highlightthickness=0)
        dot.create_oval(1, 1, 9, 9, fill=GREEN, outline="")
        dot.pack(side=tk.LEFT, padx=(12, 6))
        self.status = tk.StringVar(
            value="Connected (end-to-end encrypted). Drag & drop files here to send.  F11 = fullscreen")
        tk.Label(sb, textvariable=self.status, bg="white", fg=TEXT, font=("Segoe UI", 9),
                 anchor="w", pady=5).pack(side=tk.LEFT, fill=tk.X)

        self.canvas = tk.Canvas(self.win, bg="#111", highlightthickness=0, cursor="arrow", takefocus=1)
        self.canvas.pack(fill=tk.BOTH, expand=True)
        self.img_item = self.canvas.create_image(0, 0, anchor="nw")
        self.canvas.bind("<Configure>", self.on_resize)
        self.canvas.bind("<Motion>", self.on_motion)
        for b in (1, 2, 3):
            self.canvas.bind(f"<ButtonPress-{b}>", lambda e, b=b: self.on_button(e, b, True))
            self.canvas.bind(f"<ButtonRelease-{b}>", lambda e, b=b: self.on_button(e, b, False))
        self.canvas.bind("<MouseWheel>", self.on_wheel)
        self.canvas.bind("<Shift-MouseWheel>", lambda e: self.on_wheel(e, horizontal=True))
        self.canvas.bind("<KeyPress>", self.on_key_down)
        self.canvas.bind("<KeyRelease>", self.on_key_up)
        self.canvas.bind("<FocusIn>", lambda e: self.sync_local_clipboard())
        self.canvas.bind("<FocusOut>", lambda e: self.release_held())
        self.win.bind("<FocusIn>", lambda e: self.sync_local_clipboard())
        self.win.bind("<F11>", lambda e: self.toggle_fullscreen())
        self.canvas.focus_set()
        enable_file_drop(self.win, app.ui_call, self.on_drop_files)

        self.send_quality()
        self.sync_local_clipboard(force=True)
        threading.Thread(target=self.recv_loop, daemon=True).start()
        threading.Thread(target=self.clipboard_loop, daemon=True).start()
        self.poll()

    def update_title(self):
        if self.closed:
            return
        name = self.app.display_name(self.address, self.info.get("name", self.address))
        self.win.title(f"{name} - {APP_NAME}")
        self.tab_label.configure(text=f"🖥  {name}")

    # ---- network ----
    def safe_send_json(self, mtype, obj):
        try:
            self.conn.send_json(mtype, obj)
        except Exception:
            pass

    def send_quality(self):
        self.safe_send_json(M_SETTINGS, QUALITY_PRESETS[self.quality.get()])

    def on_quality(self):
        self.send_quality()
        self.app.cfg["quality"] = self.quality.get()
        save_config(self.app.cfg)
        self.canvas.focus_set()

    def recv_loop(self):
        reason = "Disconnected."
        try:
            while True:
                mtype, payload = self.conn.recv()
                if mtype == M_FRAME:
                    img = Image.open(io.BytesIO(payload))
                    img.load()
                    cw, ch = self.canvas_size
                    scale = min(cw / img.width, ch / img.height)
                    w, h = max(1, int(img.width * scale)), max(1, int(img.height * scale))
                    if (w, h) != img.size:
                        img = img.resize((w, h), Image.BILINEAR)
                    with self.frame_lock:
                        self.new_frame = (img, ((cw - w) // 2, (ch - h) // 2, w, h))
                    self.last_img = img
                elif mtype == M_FILE_START:
                    info = json.loads(payload)
                    target = self.pending_downloads.pop(int(info["req"]), None) if "req" in info else None
                    self.receiver.start(info, target)
                elif mtype == M_FILE_CHUNK:
                    self.receiver.chunk(payload)
                elif mtype == M_FILE_END:
                    self.receiver.end(json.loads(payload))
                elif mtype == M_FILE_ERR:
                    d = json.loads(payload)
                    self.receiver.abort(int(d["id"]), d.get("error", "error"))
                    self.transfers.finish(int(d["id"]), f"Transfer failed: {d.get('error')}")
                elif mtype == M_LIST_RESULT:
                    d = json.loads(payload)
                    self.app.ui_call(lambda d=d: self.browser and self.browser.show(d))
                elif mtype == M_CLIPBOARD:
                    self.clip_seq = apply_clipboard_payload(payload)
                elif mtype == M_BYE:
                    reason = "The remote PC ended the session."
                    break
        except Exception:
            pass
        self.receiver.abort_all()
        if not self.closed:
            self.app.ui_call(lambda: self.on_lost(reason))

    def on_lost(self, reason):
        if self.closed:
            return
        self.close(send_bye=False)
        messagebox.showinfo(APP_NAME, reason)

    # ---- display ----
    def poll(self):
        if self.closed:
            return
        with self.frame_lock:
            nf, self.new_frame = self.new_frame, None
        if nf:
            img, disp = nf
            self.photo = ImageTk.PhotoImage(img)
            self.canvas.itemconfigure(self.img_item, image=self.photo)
            self.canvas.coords(self.img_item, disp[0], disp[1])
            self.disp = disp
        s = self.transfers.summary()
        if s:
            self.status.set(s)
        self.win.after(15, self.poll)

    def on_resize(self, e):
        self.canvas_size = (max(1, e.width), max(1, e.height))

    def toggle_fullscreen(self):
        self.win.attributes("-fullscreen", not self.win.attributes("-fullscreen"))
        self.canvas.focus_set()

    # ---- input ----
    def norm(self, e):
        ox, oy, w, h = self.disp
        return (e.x - ox) / w, (e.y - oy) / h

    def on_motion(self, e):
        now = time.time()
        if now - self.last_move < 0.012:
            return
        self.last_move = now
        x, y = self.norm(e)
        if -0.01 <= x <= 1.01 and -0.01 <= y <= 1.01:
            self.safe_send_json(M_MOUSE_MOVE, {"x": x, "y": y})

    def on_button(self, e, b, down):
        self.canvas.focus_set()
        x, y = self.norm(e)
        self.safe_send_json(M_MOUSE_BTN, {"x": x, "y": y, "b": b, "down": down})

    def on_wheel(self, e, horizontal=False):
        steps = int(e.delta / 120) or (1 if e.delta > 0 else -1)
        if horizontal:
            self.safe_send_json(M_SCROLL, {"dx": -steps, "dy": 0})
        else:
            self.safe_send_json(M_SCROLL, {"dx": 0, "dy": steps})

    @staticmethod
    def key_ident(e):
        if e.keysym in SPECIAL_KEYS:
            return {"s": SPECIAL_KEYS[e.keysym]}
        if re.fullmatch(r"F\d{1,2}", e.keysym):
            return {"s": e.keysym.lower()}
        if e.char and len(e.char) == 1 and ord(e.char) >= 32:
            return {"c": e.char}
        if len(e.keysym) == 1:
            return {"c": e.keysym.lower()}
        return None

    def sync_local_clipboard(self, force=False):
        if self.closed:
            return
        seq = get_clipboard_seq()
        if not force and seq == self.clip_seq:
            return
        self.clip_seq = seq
        payload = read_clipboard_payload()
        if payload:
            try:
                self.conn.send(M_CLIPBOARD, payload)
            except Exception:
                pass

    def clipboard_loop(self):
        while not self.closed:
            time.sleep(0.3)
            if self.closed:
                break
            self.sync_local_clipboard()

    def _try_paste_local_files(self):
        with _CLIP_LOCK:
            seq = get_clipboard_seq()
            if seq == self.last_file_paste_seq:
                return False
            if not _CLIP_OK or not _user32.IsClipboardFormatAvailable(_CF_HDROP):
                return False
            paths = get_clipboard_files()
        if not paths:
            return False
        items = collect_drop_files(paths)
        if not items:
            return False
        self.last_file_paste_seq = seq
        self.clip_seq = seq
        pb = {"id": secrets.randbits(31), "total": len(items)}
        threading.Thread(target=send_files_batch, args=(self.conn, items, self.transfers),
                         kwargs={"paste_batch": pb}, daemon=True).start()
        self.status.set(f"Pasting {len(items)} file(s) to remote desktop…")
        return True

    def on_key_down(self, e):
        if e.keysym == "F11":
            return "break"
        if (e.state & 0x4) and e.keysym.lower() == "v":
            if self._try_paste_local_files():
                self.suppressed_keys.add(e.keycode)
                return "break"
            self.sync_local_clipboard()
        ident = self.held.get(e.keycode) or self.key_ident(e)
        if ident:
            self.held[e.keycode] = ident
            self.safe_send_json(M_KEY, {"k": ident, "down": True})
        return "break"

    def on_key_up(self, e):
        if e.keycode in self.suppressed_keys:
            self.suppressed_keys.discard(e.keycode)
            return "break"
        ident = self.held.pop(e.keycode, None) or self.key_ident(e)
        if ident:
            self.safe_send_json(M_KEY, {"k": ident, "down": False})
        return "break"

    def release_held(self):
        for ident in self.held.values():
            self.safe_send_json(M_KEY, {"k": ident, "down": False})
        self.held.clear()

    # ---- files ----
    def send_paths(self, paths, dest_dir=None, on_done=None):
        items = collect_drop_files(paths)
        if not items:
            return 0
        threading.Thread(target=send_files_batch, args=(self.conn, items, self.transfers),
                         kwargs={"dest_dir": dest_dir, "on_done": on_done}, daemon=True).start()
        dest_label = dest_dir or "Downloads\\Superdesk Received"
        self.status.set(f"Sending {len(items)} file(s) → remote '{dest_label}'")
        return len(items)

    def on_drop_files(self, paths):
        if self.closed:
            return
        n = self.send_paths(paths)
        if not n:
            self.status.set("Dropped folder is empty.")

    def pick_and_send(self, dest_dir=None, on_done=None):
        paths = filedialog.askopenfilenames(parent=self.win, title="Send files to remote PC")
        if paths:
            self.send_paths(paths, dest_dir=dest_dir, on_done=on_done)

    def request_download(self, remote_path, local_path):
        req = secrets.randbits(31)
        self.pending_downloads[req] = local_path
        self.safe_send_json(M_GET, {"path": remote_path, "req": req})

    def open_browser(self):
        if self.browser and self.browser.alive():
            self.browser.top.lift()
            return
        self.browser = RemoteBrowser(self)

    def close(self, send_bye=True):
        if self.closed:
            return
        self.closed = True
        self.release_held()
        if send_bye:
            try:
                self.conn.send(M_BYE)
            except Exception:
                pass
        self.conn.close()
        try:
            self.app.save_thumb(self.address, self.last_img)
        except Exception:
            pass
        try:
            self.win.destroy()
        except Exception:
            pass
        self.app.viewer_closed(self)


class RemoteBrowser:
    def __init__(self, viewer):
        self.viewer = viewer
        self.path = ""
        self.top = tk.Toplevel(viewer.win)
        self.top.title("Remote File Manager")
        self.top.geometry("720x480")

        nav = ttk.Frame(self.top, padding=4)
        nav.pack(fill=tk.X)
        ttk.Button(nav, text="⬆ Up", command=self.up).pack(side=tk.LEFT)
        ttk.Button(nav, text="💻 Drives", command=lambda: self.go("")).pack(side=tk.LEFT, padx=2)
        self.path_var = tk.StringVar()
        ent = ttk.Entry(nav, textvariable=self.path_var)
        ent.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=4)
        ent.bind("<Return>", lambda e: self.go(self.path_var.get()))
        ttk.Button(nav, text="Go", command=lambda: self.go(self.path_var.get())).pack(side=tk.LEFT)
        ttk.Button(nav, text="⟳", width=3, command=lambda: self.go(self.path)).pack(side=tk.LEFT, padx=2)

        frame = ttk.Frame(self.top)
        frame.pack(fill=tk.BOTH, expand=True, padx=4)
        self.tree = ttk.Treeview(frame, columns=("size", "type"), selectmode="extended")
        self.tree.heading("#0", text="Name")
        self.tree.heading("size", text="Size")
        self.tree.heading("type", text="Type")
        self.tree.column("#0", width=420)
        self.tree.column("size", width=100, anchor="e")
        self.tree.column("type", width=80)
        sb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.bind("<Double-1>", self.on_double)

        btns = ttk.Frame(self.top, padding=4)
        btns.pack(fill=tk.X)
        ttk.Button(btns, text="⬇ Download selected", command=self.download).pack(side=tk.LEFT)
        ttk.Button(btns, text="⬆ Upload to this folder", command=self.upload).pack(side=tk.LEFT, padx=4)
        self.msg = tk.StringVar()
        ttk.Label(btns, textvariable=self.msg).pack(side=tk.LEFT, padx=8)
        self.entries = {}
        enable_file_drop(self.top, viewer.app.ui_call, self.on_drop_files)
        self.go("")

    def alive(self):
        try:
            return bool(self.top.winfo_exists())
        except Exception:
            return False

    def go(self, path):
        self.msg.set("Loading…")
        self.viewer.safe_send_json(M_LIST, {"path": path})

    def up(self):
        if not self.path:
            return
        parent = os.path.dirname(self.path.rstrip("\\/"))
        if parent == self.path.rstrip("\\/") or len(self.path) <= 3:
            parent = ""
        elif len(parent) == 2 and parent[1] == ":":
            parent += "\\"
        self.go(parent)

    def show(self, d):
        if not self.alive():
            return
        if d.get("error"):
            self.msg.set(f"Error: {d['error']}")
            return
        self.path = d["path"]
        self.path_var.set(self.path)
        self.tree.delete(*self.tree.get_children())
        self.entries = {}
        for e in d["entries"]:
            iid = self.tree.insert("", "end", text=("📁 " if e["dir"] else "📄 ") + e["name"],
                                   values=("" if e["dir"] else human_size(e["size"]),
                                           "Folder" if e["dir"] else "File"))
            self.entries[iid] = e
        hint = "  •  Drag & drop files here to upload" if self.path else "  •  Open a folder to drop files into it"
        self.msg.set(f"{len(d['entries'])} items{hint}")

    def full(self, name):
        return name if not self.path else os.path.join(self.path, name)

    def on_double(self, _):
        sel = self.tree.selection()
        if sel and self.entries[sel[0]]["dir"]:
            self.go(self.full(self.entries[sel[0]]["name"]))

    def download(self):
        files = [self.entries[i] for i in self.tree.selection() if not self.entries[i]["dir"]]
        if not files:
            messagebox.showinfo(APP_NAME, "Select one or more files (not folders) to download.", parent=self.top)
            return
        if len(files) == 1:
            local = filedialog.asksaveasfilename(parent=self.top, initialfile=files[0]["name"],
                                                 title="Save file as")
            if local:
                self.viewer.request_download(self.full(files[0]["name"]), local)
        else:
            folder = filedialog.askdirectory(parent=self.top, title="Choose download folder")
            if folder:
                for f in files:
                    local = unique_path(os.path.join(folder, safe_name(f["name"])))
                    self.viewer.request_download(self.full(f["name"]), local)
        self.msg.set("Downloading… (progress in the main window status bar)")

    def upload(self):
        if not self.path:
            messagebox.showinfo(APP_NAME, "Open a folder first.", parent=self.top)
            return
        cur = self.path
        self.viewer.pick_and_send(dest_dir=cur, on_done=lambda: self.viewer.app.ui_call(
            lambda: self.alive() and self.path == cur and self.go(cur)))

    def on_drop_files(self, paths):
        if not self.alive():
            return
        if not self.path:
            self.msg.set("Open a folder first to drag & drop files into it.")
            return
        cur = self.path
        n = self.viewer.send_paths(paths, dest_dir=cur, on_done=lambda: self.viewer.app.ui_call(
            lambda: self.alive() and self.path == cur and self.go(cur)))
        if n:
            self.msg.set(f"Uploading {n} file(s)…")
        else:
            self.msg.set("Dropped folder is empty.")


# --------------------------------------------------------------------------- #
# Main window (AnyDesk-style)
# --------------------------------------------------------------------------- #
RED = "#EF443B"
RED_HOVER = "#D9362E"
BG = "#F3F3F3"
TEXT = "#2B2B2B"
MUTED = "#8A8A8A"
BORDER = "#E2E2E2"
GREEN = "#2EAD4B"
GREY = "#BBBBBB"
MAX_RECENT = 9
THUMB_SIZE = (230, 130)


def make_icon_image(size):
    s = 256
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((8, 8, 248, 248), radius=48, fill=(239, 68, 59, 255))
    d.rounded_rectangle((44, 60, 212, 170), radius=12, fill=(255, 255, 255, 255))
    d.rectangle((56, 72, 200, 158), fill=(239, 68, 59, 255))
    d.rectangle((112, 170, 144, 196), fill=(255, 255, 255, 255))
    d.rounded_rectangle((80, 192, 176, 208), radius=6, fill=(255, 255, 255, 255))
    return img.resize((size, size), Image.LANCZOS)


def placeholder_thumb():
    w, h = THUMB_SIZE
    img = Image.new("RGB", (w, h), (88, 94, 102))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((w // 2 - 34, h // 2 - 28, w // 2 + 34, h // 2 + 14), radius=4, outline="white", width=3)
    d.rectangle((w // 2 - 4, h // 2 + 14, w // 2 + 4, h // 2 + 24), fill="white")
    d.rectangle((w // 2 - 18, h // 2 + 24, w // 2 + 18, h // 2 + 27), fill="white")
    return img


# Windows DPAPI: saved passwords are encrypted so only your Windows account can read them.
class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data, protect):
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _DataBlob()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not fn(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        raise OSError("DPAPI failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def protect_str(s):
    return base64.b64encode(_dpapi(s.encode("utf-8"), True)).decode("ascii")


def unprotect_str(s):
    return _dpapi(base64.b64decode(s), False).decode("utf-8")


class FlatButton(tk.Label):
    def __init__(self, parent, text, command, bg=RED, fg="white", hover=RED_HOVER,
                 font=("Segoe UI", 10, "bold"), padx=14, pady=6, **kw):
        super().__init__(parent, text=text, bg=bg, fg=fg, font=font, padx=padx, pady=pady,
                         cursor="hand2", **kw)
        self._bg, self._fg, self._hover = bg, fg, hover
        self.command = command
        self.enabled = True
        self.bind("<Enter>", lambda e: self.enabled and self.configure(bg=self._hover))
        self.bind("<Leave>", lambda e: self.configure(bg=self._bg))
        self.bind("<ButtonRelease-1>", self._click)

    def _click(self, e):
        if self.enabled and self.command and 0 <= e.x < self.winfo_width() and 0 <= e.y < self.winfo_height():
            self.command()

    def set_enabled(self, on):
        self.enabled = on
        self.configure(fg=self._fg if on else GREY, cursor="hand2" if on else "arrow")

    def set_colors(self, bg, hover, fg=None):
        self._bg, self._hover = bg, hover
        if fg:
            self._fg = fg
        self.configure(bg=bg, fg=self._fg)


class PlaceholderEntry(tk.Entry):
    def __init__(self, parent, placeholder, **kw):
        super().__init__(parent, **kw)
        self.placeholder = placeholder
        self.normal_fg = kw.get("fg", TEXT)
        self.showing = False
        self.bind("<FocusIn>", self._in, add="+")
        self.bind("<FocusOut>", self._out, add="+")
        self._out()

    def _out(self, _=None):
        if not self.get():
            self.showing = True
            self.configure(fg=MUTED)
            self.insert(0, self.placeholder)

    def _in(self, _=None):
        if self.showing:
            self.delete(0, "end")
            self.configure(fg=self.normal_fg)
            self.showing = False

    def value(self):
        return "" if self.showing else self.get().strip()

    def set_value(self, v):
        self._in()
        self.delete(0, "end")
        self.insert(0, v)


def center_on(win, parent):
    win.update_idletasks()
    x = parent.winfo_rootx() + (parent.winfo_width() - win.winfo_width()) // 2
    y = parent.winfo_rooty() + (parent.winfo_height() - win.winfo_height()) // 3
    win.geometry(f"+{max(0, x)}+{max(0, y)}")


def dialog_shell(parent, title, heading):
    t = tk.Toplevel(parent, bg="white")
    t.title(title)
    t.resizable(False, False)
    t.transient(parent)
    tk.Label(t, text=heading, bg=RED, fg="white", font=("Segoe UI", 12, "bold"),
             padx=18, pady=10, anchor="w").pack(fill=tk.X)
    body = tk.Frame(t, bg="white", padx=22, pady=16)
    body.pack(fill=tk.BOTH, expand=True)
    return t, body


class PasswordDialog:
    def __init__(self, parent, addr, error=None):
        self.result = None
        self.top, body = dialog_shell(parent, "Authorization", "🔒  Authorization required")
        tk.Label(body, text=f"Enter the password for  {addr}", bg="white", fg=TEXT,
                 font=("Segoe UI", 10)).pack(anchor="w")
        if error:
            tk.Label(body, text=error, bg="white", fg=RED, font=("Segoe UI", 9)).pack(anchor="w", pady=(4, 0))
        ef = tk.Frame(body, bg=BORDER, padx=1, pady=1)
        ef.pack(fill=tk.X, pady=10)
        self.pw = tk.Entry(ef, show="•", relief="flat", font=("Consolas", 14), width=28)
        self.pw.pack(fill=tk.X, ipady=5, ipadx=6)
        self.remember = tk.BooleanVar(value=True)
        tk.Checkbutton(body, text="Remember password (log in automatically next time)", variable=self.remember,
                       bg="white", activebackground="white", fg=TEXT, font=("Segoe UI", 9)).pack(anchor="w")
        btns = tk.Frame(body, bg="white")
        btns.pack(fill=tk.X, pady=(14, 0))
        FlatButton(btns, "Connect", self.ok).pack(side=tk.RIGHT)
        FlatButton(btns, "Cancel", self.top.destroy, bg="#EEEEEE", fg=TEXT, hover="#E0E0E0").pack(side=tk.RIGHT, padx=8)
        self.pw.bind("<Return>", lambda e: self.ok())
        self.top.bind("<Escape>", lambda e: self.top.destroy())
        center_on(self.top, parent)
        self.top.grab_set()
        self.pw.focus_set()
        parent.wait_window(self.top)

    def ok(self):
        if self.pw.get():
            self.result = (self.pw.get(), self.remember.get())
            self.top.destroy()


class RenameDialog:
    def __init__(self, parent, addr, current_name, original_name=None, has_alias=False):
        self.result = None  # None = cancelled, "" = reset to default, str = new name
        self.top, body = dialog_shell(parent, "Rename Desk", "✎  Rename Remote Desk")
        sub = f"{addr}  ({original_name})" if original_name and original_name != addr else addr
        tk.Label(body, text=f"Enter a custom name for  {sub}", bg="white", fg=TEXT,
                 font=("Segoe UI", 10)).pack(anchor="w")
        ef = tk.Frame(body, bg=BORDER, padx=1, pady=1)
        ef.pack(fill=tk.X, pady=(10, 6))
        self.entry = tk.Entry(ef, relief="flat", font=("Segoe UI", 12), width=30)
        self.entry.insert(0, current_name or "")
        self.entry.pack(fill=tk.X, ipady=5, ipadx=6)
        tk.Label(body, text="Leave blank to use the remote PC's default name.", bg="white", fg=MUTED,
                 font=("Segoe UI", 8)).pack(anchor="w")
        btns = tk.Frame(body, bg="white")
        btns.pack(fill=tk.X, pady=(14, 0))
        if has_alias:
            FlatButton(btns, "Reset", self.reset, bg="#EEEEEE", fg=TEXT, hover="#E0E0E0").pack(side=tk.LEFT)
        FlatButton(btns, "Save", self.ok).pack(side=tk.RIGHT)
        FlatButton(btns, "Cancel", self.top.destroy, bg="#EEEEEE", fg=TEXT, hover="#E0E0E0").pack(side=tk.RIGHT, padx=8)
        self.entry.bind("<Return>", lambda e: self.ok())
        self.top.bind("<Escape>", lambda e: self.top.destroy())
        center_on(self.top, parent)
        self.top.grab_set()
        self.entry.focus_set()
        self.entry.select_range(0, "end")
        parent.wait_window(self.top)

    def ok(self):
        self.result = self.entry.get().strip()
        self.top.destroy()

    def reset(self):
        self.result = ""
        self.top.destroy()


class SettingsDialog:
    def __init__(self, app):
        self.app = app
        self.top, body = dialog_shell(app.root, "Settings", "⚙  Settings")
        lbl = dict(bg="white", fg=TEXT, font=("Segoe UI", 10))
        tk.Label(body, text="Listening port (default 7171)", **lbl).pack(anchor="w")
        ef = tk.Frame(body, bg=BORDER, padx=1, pady=1)
        ef.pack(anchor="w", pady=(4, 12))
        self.port = tk.Entry(ef, relief="flat", font=("Segoe UI", 11), width=10)
        self.port.insert(0, str(app.cfg["port"]))
        self.port.pack(ipady=4, ipadx=6)
        cb = dict(bg="white", activebackground="white", fg=TEXT, font=("Segoe UI", 10))
        self.auto = tk.BooleanVar(value=app.cfg["auto_host"])
        self.boot = tk.BooleanVar(value=app.cfg.get("run_at_startup", False))
        tk.Checkbutton(body, text="Start hosting automatically when Superdesk opens", variable=self.auto, **cb).pack(anchor="w")
        tk.Checkbutton(body, text="Launch Superdesk when Windows starts (unattended access)", variable=self.boot, **cb).pack(anchor="w")
        tk.Label(body, text=f"Received files are saved to:\n{RECEIVE_DIR}", bg="white", fg=MUTED,
                 font=("Segoe UI", 9), justify="left").pack(anchor="w", pady=(12, 0))
        btns = tk.Frame(body, bg="white")
        btns.pack(fill=tk.X, pady=(16, 0))
        FlatButton(btns, "Save", self.save).pack(side=tk.RIGHT)
        FlatButton(btns, "Cancel", self.top.destroy, bg="#EEEEEE", fg=TEXT, hover="#E0E0E0").pack(side=tk.RIGHT, padx=8)
        center_on(self.top, app.root)
        self.top.grab_set()

    def save(self):
        try:
            port = int(self.port.get())
            assert 1 <= port <= 65535
        except Exception:
            messagebox.showwarning(APP_NAME, "Port must be a number between 1 and 65535.", parent=self.top)
            return
        self.app.apply_settings(port, self.auto.get(), self.boot.get())
        self.top.destroy()


class App:
    def __init__(self, startup=False):
        self.cfg = load_config()
        self.cfg.setdefault("password", random_password())
        if self.cfg.get("port") in (None, 7070):
            self.cfg["port"] = DEFAULT_PORT
        if self.cfg.get("config_version", 1) < 2:
            self.cfg["auto_host"] = True
            self.cfg["config_version"] = 2
        self.cfg.setdefault("auto_host", True)
        self.cfg.setdefault("quality", "Medium")
        if not isinstance(self.cfg.get("aliases"), dict):
            self.cfg["aliases"] = {}
        recent = self.cfg.get("recent", [])
        self.cfg["recent"] = [r if isinstance(r, dict) else {"addr": r} for r in recent][:MAX_RECENT]
        save_config(self.cfg)

        self.q = queue.Queue()
        self.host = None
        self.viewers = []
        self.thumb_refs = []
        self.card_cols = 0
        self.connecting = False
        self.discovered = {}
        self.disc_running = True
        self.disc_sock = None

        self.root = tk.Tk()
        self.root.title(APP_NAME)
        self.root.geometry("1080x640")
        self.root.minsize(920, 560)
        self.root.configure(bg=BG)
        self.root.protocol("WM_DELETE_WINDOW", self.quit)
        self.icon_big = ImageTk.PhotoImage(make_icon_image(64))
        self.icon_small = ImageTk.PhotoImage(make_icon_image(32))
        self.icon_logo = ImageTk.PhotoImage(make_icon_image(30))
        self.root.iconphoto(True, self.icon_big)
        style = ttk.Style()
        try:
            style.theme_use("vista")
        except Exception:
            pass

        self._build_topbar()
        self._build_statusbar()
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill=tk.BOTH, expand=True)
        self._build_sidebar(body)
        self._build_main(body)
        self.refresh_address()
        auto_start = self.cfg["auto_host"] or startup
        self.update_host_ui("Starting host…" if auto_start else "Offline — click Start Hosting to allow remote access.")
        enable_file_drop(self.root, self.ui_call, self.on_host_drop)

        self.root.after(15, self.process_queue)
        threading.Thread(target=self._discover_loop, daemon=True).start()
        self.root.after(3000, self._prune_discovered)
        if auto_start:
            self.root.after(50, self.start_host)
        if startup:
            self.root.after(500, self.root.iconify)

    # ------------------------------------------------------------------ UI
    def _build_topbar(self):
        top = tk.Frame(self.root, bg="white", height=62)
        top.pack(side=tk.TOP, fill=tk.X)
        top.pack_propagate(False)
        tk.Label(top, image=self.icon_logo, bg="white").pack(side=tk.LEFT, padx=(16, 8))
        tk.Label(top, text="Superdesk", bg="white", fg=TEXT, font=("Segoe UI", 15, "bold")).pack(side=tk.LEFT)
        self.menu_btn = FlatButton(top, "☰", self.show_menu, bg="white", fg=TEXT, hover="#EEEEEE",
                                   font=("Segoe UI", 15), padx=12, pady=2)
        self.menu_btn.pack(side=tk.RIGHT, padx=10)

        center = tk.Frame(top, bg="white")
        center.pack(side=tk.LEFT, padx=(48, 0))
        ef = tk.Frame(center, bg=BORDER, padx=1, pady=1)
        ef.pack(side=tk.LEFT)
        self.addr_entry = PlaceholderEntry(ef, "Enter Remote Address", relief="flat", font=("Segoe UI", 12),
                                           width=34, bg="white", fg=TEXT, insertbackground=TEXT)
        self.addr_entry.pack(ipady=7, ipadx=8)
        self.addr_entry.bind("<Return>", lambda e: self.connect())
        self.connect_btn = FlatButton(center, "Connect  ➜", self.connect, font=("Segoe UI", 11, "bold"), pady=8)
        self.connect_btn.pack(side=tk.LEFT, padx=(8, 0))
        tk.Frame(self.root, bg=BORDER, height=1).pack(side=tk.TOP, fill=tk.X)

        self.menu = tk.Menu(self.root, tearoff=0)
        self.menu.add_command(label="Settings…", command=lambda: SettingsDialog(self))
        self.menu.add_command(label="Open received files", command=self.open_received)
        self.menu.add_separator()
        self.menu.add_command(label="About Superdesk", command=lambda: messagebox.showinfo(
            APP_NAME, f"{APP_NAME} {VERSION}\nPersonal remote desktop — no time limits.\n"
                      "End-to-end encrypted (AES-256-GCM)."))

    def _build_statusbar(self):
        sb = tk.Frame(self.root, bg="white")
        sb.pack(side=tk.BOTTOM, fill=tk.X)
        tk.Frame(self.root, bg=BORDER, height=1).pack(side=tk.BOTTOM, fill=tk.X)
        self.status_dot = tk.Canvas(sb, width=10, height=10, bg="white", highlightthickness=0)
        self.status_dot_id = self.status_dot.create_oval(1, 1, 9, 9, fill=GREEN, outline="")
        self.status_dot.pack(side=tk.LEFT, padx=(14, 6))
        self.status_text = tk.StringVar(value="Superdesk ready to connect. All connections are end-to-end encrypted.")
        tk.Label(sb, textvariable=self.status_text, bg="white", fg=TEXT, font=("Segoe UI", 9),
                 pady=5).pack(side=tk.LEFT)
        tk.Label(sb, text=f"v{VERSION}", bg="white", fg=MUTED, font=("Segoe UI", 9)).pack(side=tk.RIGHT, padx=12)

    def _build_sidebar(self, body):
        side = tk.Frame(body, bg="white", width=330)
        side.pack(side=tk.LEFT, fill=tk.Y)
        side.pack_propagate(False)
        tk.Frame(body, bg=BORDER, width=1).pack(side=tk.LEFT, fill=tk.Y)
        pad = tk.Frame(side, bg="white", padx=24, pady=20)
        pad.pack(fill=tk.BOTH, expand=True)
        w = dict(bg="white")

        tk.Label(pad, text="This Desk", fg=TEXT, font=("Segoe UI", 16, "bold"), **w).pack(anchor="w")
        tk.Label(pad, text="Your desk can be accessed with this address.", fg=MUTED,
                 font=("Segoe UI", 9), **w).pack(anchor="w", pady=(2, 16))

        tk.Label(pad, text="YOUR ADDRESS", fg=MUTED, font=("Segoe UI", 8, "bold"), **w).pack(anchor="w")
        row = tk.Frame(pad, **w)
        row.pack(fill=tk.X)
        self.addr_label = tk.Label(row, text="", fg=RED, font=("Segoe UI", 20), **w)
        self.addr_label.pack(side=tk.LEFT)
        FlatButton(row, "⧉", self.copy_address, bg="white", fg=MUTED, hover="#EEEEEE",
                   font=("Segoe UI", 13), padx=6, pady=0).pack(side=tk.RIGHT)
        self.other_ips = tk.Label(pad, text="", fg=MUTED, font=("Segoe UI", 8), wraplength=280,
                                  justify="left", **w)
        self.other_ips.pack(anchor="w")

        tk.Frame(pad, bg=BORDER, height=1).pack(fill=tk.X, pady=16)

        tk.Label(pad, text="PASSWORD", fg=MUTED, font=("Segoe UI", 8, "bold"), **w).pack(anchor="w")
        row = tk.Frame(pad, **w)
        row.pack(fill=tk.X, pady=(4, 0))
        ef = tk.Frame(row, bg=BORDER, padx=1, pady=1)
        ef.pack(side=tk.LEFT)
        self.pw_var = tk.StringVar(value=self.cfg["password"])
        self.pw_entry = tk.Entry(ef, textvariable=self.pw_var, show="•", relief="flat", font=("Consolas", 13),
                                 width=14, disabledbackground="#FAFAFA", disabledforeground=TEXT)
        self.pw_entry.pack(ipady=4, ipadx=6)
        self.pw_entry.bind("<FocusOut>", lambda e: self.save_password())
        self.pw_entry.bind("<Return>", lambda e: (self.save_password(), self.root.focus_set()))
        FlatButton(row, "👁", self.toggle_pw_visible, bg="white", fg=MUTED, hover="#EEEEEE",
                   font=("Segoe UI", 11), padx=6, pady=2).pack(side=tk.LEFT, padx=(6, 0))
        FlatButton(row, "New", self.new_password, bg="white", fg=RED, hover="#FDECEB",
                   font=("Segoe UI", 9, "bold"), padx=6, pady=4).pack(side=tk.LEFT)

        tk.Frame(pad, bg=BORDER, height=1).pack(fill=tk.X, pady=16)

        row = tk.Frame(pad, **w)
        row.pack(fill=tk.X)
        self.host_dot = tk.Canvas(row, width=12, height=12, highlightthickness=0, **w)
        self.host_dot_id = self.host_dot.create_oval(1, 1, 11, 11, fill=GREY, outline="")
        self.host_dot.pack(side=tk.LEFT, padx=(0, 8), anchor="n", pady=4)
        self.host_status = tk.Label(row, text="", fg=TEXT, font=("Segoe UI", 9), wraplength=250,
                                    justify="left", **w)
        self.host_status.pack(side=tk.LEFT, fill=tk.X)

        self.host_btn = FlatButton(pad, "▶  Start Hosting", self.toggle_host, font=("Segoe UI", 11, "bold"), pady=9)
        self.host_btn.pack(fill=tk.X, pady=(14, 0))

        self.session_box = tk.Frame(pad, **w)
        sec = dict(bg="#F1F1F1", fg=TEXT, hover="#E4E4E4", font=("Segoe UI", 9), pady=6)
        FlatButton(self.session_box, "⬆  Send file to viewer", self.host_send, **sec).pack(fill=tk.X, pady=(8, 0))
        FlatButton(self.session_box, "✖  Disconnect viewer", self.kick, **sec).pack(fill=tk.X, pady=(6, 0))
        tk.Label(self.session_box, text="Tip: Drag & drop files onto this window to send.",
                 fg=MUTED, font=("Segoe UI", 8), wraplength=280, justify="left", **w).pack(anchor="w", pady=(6, 0))
        self.host_xfer = tk.Label(pad, text="", fg=MUTED, font=("Segoe UI", 8), wraplength=280,
                                  justify="left", **w)
        self.host_xfer.pack(anchor="w", pady=(8, 0))

        tk.Label(pad, text="Tip: ☰ → Settings → “Launch Superdesk when Windows starts” for unattended access.",
                 fg=MUTED, font=("Segoe UI", 8), wraplength=280, justify="left", **w).pack(side=tk.BOTTOM, anchor="w")

    def _build_main(self, body):
        main = tk.Frame(body, bg=BG, padx=28, pady=20)
        main.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.disc_section = tk.Frame(main, bg=BG)
        tk.Label(self.disc_section, text="Discovered on this Wi-Fi", bg=BG, fg=TEXT,
                 font=("Segoe UI", 16, "bold")).pack(anchor="w")
        self.disc_cards = tk.Frame(self.disc_section, bg=BG)
        self.disc_cards.pack(fill=tk.X, pady=(10, 18))

        self.recent_hdr = tk.Frame(main, bg=BG)
        self.recent_hdr.pack(fill=tk.X)
        tk.Label(self.recent_hdr, text="Recent Sessions", bg=BG, fg=TEXT,
                 font=("Segoe UI", 16, "bold")).pack(side=tk.LEFT)
        self.cards = tk.Frame(main, bg=BG)
        self.cards.pack(fill=tk.BOTH, expand=True, pady=(14, 0))
        self.cards.bind("<Configure>", self.on_cards_resize)

    def _discover_loop(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", DISCOVERY_PORT))
            sock.settimeout(1.0)
            self.disc_sock = sock
            own = set(local_ips()) | {"127.0.0.1"}
            while self.disc_running:
                try:
                    data, (ip, _) = sock.recvfrom(1024)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if ip in own:
                    continue
                try:
                    msg = json.loads(data.decode("utf-8"))
                    if msg.get("app") != APP_NAME:
                        continue
                    port = int(msg.get("port", DEFAULT_PORT))
                    name = str(msg.get("name") or ip)
                except Exception:
                    continue
                addr = ip if port == DEFAULT_PORT else f"{ip}:{port}"
                self.ui_call(lambda a=addr, n=name: self._on_discovered(a, n))
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def _on_discovered(self, addr, name):
        changed = addr not in self.discovered or self.discovered[addr]["name"] != name
        self.discovered[addr] = {"addr": addr, "name": name, "seen": time.time()}
        if changed:
            self.render_discovered()

    def _prune_discovered(self):
        if not self.disc_running:
            return
        now = time.time()
        stale = [a for a, d in self.discovered.items() if now - d["seen"] > 7]
        if stale:
            for a in stale:
                self.discovered.pop(a, None)
            self.render_discovered()
        self.root.after(3000, self._prune_discovered)

    def render_discovered(self):
        for wdg in self.disc_cards.winfo_children():
            wdg.destroy()
        if not self.discovered:
            self.disc_section.pack_forget()
            return
        self.disc_section.pack(fill=tk.X, before=self.recent_hdr)
        for i, d in enumerate(self.discovered.values()):
            addr = d["addr"]
            shown = self.display_name(addr, d["name"])
            card = tk.Frame(self.disc_cards, bg="white", highlightthickness=1,
                            highlightbackground=BORDER, cursor="hand2", padx=14, pady=10)
            card.grid(row=0, column=i, padx=(0, 12), pady=(0, 4), sticky="nw")
            top = tk.Frame(card, bg="white")
            top.pack(fill=tk.X)
            dot = tk.Canvas(top, width=10, height=10, bg="white", highlightthickness=0)
            dot.create_oval(1, 1, 9, 9, fill=GREEN, outline="")
            dot.pack(side=tk.LEFT, padx=(0, 6))
            n = tk.Label(top, text=shown, bg="white", fg=TEXT, font=("Segoe UI", 10, "bold"))
            n.pack(side=tk.LEFT)
            ren = FlatButton(top, "✎", lambda ad=addr: self.rename_desk(ad), bg="white", fg=MUTED,
                             hover="#EEEEEE", font=("Segoe UI", 9), padx=4, pady=0)
            ren.pack(side=tk.RIGHT, padx=(8, 0))
            a = tk.Label(card, text=f"{addr}  •  Same Wi-Fi", bg="white", fg=MUTED, font=("Segoe UI", 9))
            a.pack(anchor="w", pady=(3, 0))
            for wdg in (card, top, dot, n, a):
                wdg.bind("<Button-1>", lambda e, ad=addr: self.connect(ad))
                wdg.bind("<Enter>", lambda e, c=card: c.configure(highlightbackground=RED))
                wdg.bind("<Leave>", lambda e, c=card: c.configure(highlightbackground=BORDER))
                wdg.bind("<Button-3>", lambda e, ad=addr: self.disc_menu(e, ad))

    def disc_menu(self, e, addr):
        m = tk.Menu(self.root, tearoff=0)
        m.add_command(label="Connect", command=lambda: self.connect(addr))
        m.add_command(label="Rename…", command=lambda: self.rename_desk(addr))
        m.tk_popup(e.x_root, e.y_root)

    # ------------------------------------------------------------ helpers
    def ui_call(self, fn):
        self.q.put(fn)

    def process_queue(self):
        try:
            while True:
                self.q.get_nowait()()
        except queue.Empty:
            pass
        if self.host:
            self.host_xfer.configure(text=self.host.transfers.summary())
        self.root.after(15, self.process_queue)

    def set_status(self, text, color=GREEN):
        self.status_text.set(text)
        self.status_dot.itemconfigure(self.status_dot_id, fill=color)

    def show_menu(self):
        b = self.menu_btn
        self.menu.tk_popup(b.winfo_rootx() + b.winfo_width() - 160, b.winfo_rooty() + b.winfo_height())

    @staticmethod
    def open_received():
        os.makedirs(RECEIVE_DIR, exist_ok=True)
        os.startfile(RECEIVE_DIR)

    def refresh_address(self):
        ips = local_ips()
        lan = [ip for ip in ips if not ip.startswith("100.")]
        tailscale = [ip for ip in ips if ip.startswith("100.")]
        primary = (lan or ips)[0]
        port = self.host.port if self.host else self.cfg["port"]
        suffix = "" if port == DEFAULT_PORT else f":{port}"
        self.address_text = primary + suffix
        self.addr_label.configure(text=self.address_text)
        extra = [ip + suffix for ip in lan[1:]] + [f"{ip}{suffix} (Tailscale)" for ip in tailscale]
        self.other_ips.configure(text=("Also: " + ",  ".join(extra)) if extra else "")

    def copy_address(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.address_text)
        self.set_status(f"Address {self.address_text} copied to clipboard.")

    def toggle_pw_visible(self):
        self.pw_entry.configure(show="" if self.pw_entry.cget("show") else "•")

    def save_password(self):
        pw = self.pw_var.get().strip()
        if len(pw) < 6:
            if self.host:
                self.pw_var.set(self.host.password)
                self.set_status("Password must be at least 6 characters.", RED)
            return
        if pw != self.cfg.get("password"):
            self.cfg["password"] = pw
            save_config(self.cfg)
            if self.host:
                self.host.password = pw
                self.set_status("Password updated for future connections.")

    def new_password(self):
        self.pw_var.set(random_password())
        self.save_password()

    def apply_settings(self, port, auto, boot):
        try:
            set_run_at_startup(boot)
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Could not change the Windows startup setting:\n{e}")
            boot = self.cfg.get("run_at_startup", False)
        if boot:
            auto = True
        changed = port != self.cfg["port"]
        self.cfg.update(port=port, auto_host=auto, run_at_startup=boot)
        save_config(self.cfg)
        if not self.host:
            self.refresh_address()
            if auto:
                self.start_host()
        elif changed:
            if self.host.conn:
                messagebox.showinfo(APP_NAME, "Stop and start hosting again to use the new port.")
            else:
                self.stop_host()
                self.start_host()
        self.set_status("Settings saved.")

    # ---------------------------------------------------------- recent cards
    def thumb_path(self, addr):
        return os.path.join(CONFIG_DIR, "thumbs", hashlib.md5(addr.encode()).hexdigest() + ".png")

    def save_thumb(self, addr, img):
        if img is not None:
            os.makedirs(os.path.join(CONFIG_DIR, "thumbs"), exist_ok=True)
            ImageOps.fit(img.convert("RGB"), (THUMB_SIZE[0] * 2, THUMB_SIZE[1] * 2)).save(self.thumb_path(addr))
        self.render_recent()

    def on_cards_resize(self, e):
        cols = max(1, (e.width + 14) // (THUMB_SIZE[0] + 16))
        if cols != self.card_cols:
            self.card_cols = cols
            self.render_recent()

    def render_recent(self):
        for wdg in self.cards.winfo_children():
            wdg.destroy()
        self.thumb_refs = []
        recent = self.cfg["recent"]
        if not recent:
            tk.Label(self.cards, text="No recent sessions yet.\n\nType the address of the other PC in the bar "
                                      "above and click Connect.\nIt will appear here for one-click access.",
                     bg=BG, fg=MUTED, font=("Segoe UI", 10), justify="left").pack(anchor="nw")
            return
        cols = max(1, self.card_cols)
        for i, r in enumerate(recent):
            addr = r["addr"]
            card = tk.Frame(self.cards, bg="white", highlightthickness=1, highlightbackground=BORDER, cursor="hand2")
            card.grid(row=i // cols, column=i % cols, padx=(0, 14), pady=(0, 14), sticky="nw")
            try:
                img = ImageOps.fit(Image.open(self.thumb_path(addr)).convert("RGB"), THUMB_SIZE)
            except Exception:
                img = placeholder_thumb()
            photo = ImageTk.PhotoImage(img)
            self.thumb_refs.append(photo)
            pic = tk.Label(card, image=photo, bg="#DDDDDD", bd=0)
            pic.pack()
            info = tk.Frame(card, bg="white", padx=10, pady=8)
            info.pack(fill=tk.X)
            title_row = tk.Frame(info, bg="white")
            title_row.pack(fill=tk.X)
            shown = self.display_name(addr, r.get("name"))
            n = tk.Label(title_row, text=shown, bg="white", fg=TEXT,
                         font=("Segoe UI", 10, "bold"), anchor="w")
            n.pack(side=tk.LEFT, fill=tk.X, expand=True)
            ren = FlatButton(title_row, "✎", lambda ad=addr: self.rename_desk(ad), bg="white", fg=MUTED,
                             hover="#EEEEEE", font=("Segoe UI", 9), padx=4, pady=0)
            ren.pack(side=tk.RIGHT)
            a = tk.Label(info, text=addr + ("   🔑" if r.get("pw") else ""), bg="white", fg=MUTED,
                         font=("Segoe UI", 9), anchor="w")
            a.pack(fill=tk.X)
            for wdg in (card, pic, info, title_row, n, a):
                wdg.bind("<Button-1>", lambda e, ad=addr: self.connect(ad))
                wdg.bind("<Enter>", lambda e, c=card: c.configure(highlightbackground=RED))
                wdg.bind("<Leave>", lambda e, c=card: c.configure(highlightbackground=BORDER))
                wdg.bind("<Button-3>", lambda e, ad=addr: self.card_menu(e, ad))

    def display_name(self, addr, fallback=None):
        alias = self.cfg.get("aliases", {}).get(addr)
        if alias:
            return alias
        if fallback:
            return fallback
        r = self.find_recent(addr)
        if r and r.get("name"):
            return r["name"]
        d = self.discovered.get(addr)
        if d and d.get("name"):
            return d["name"]
        return addr

    def rename_desk(self, addr, parent=None):
        aliases = self.cfg.get("aliases", {})
        r = self.find_recent(addr)
        d = self.discovered.get(addr)
        orig = (r and r.get("name")) or (d and d.get("name")) or addr
        current = aliases.get(addr) or orig
        res = RenameDialog(parent or self.root, addr, current, orig, has_alias=addr in aliases).result
        if res is not None:
            self.set_alias(addr, res)

    def set_alias(self, addr, name):
        name = (name or "").strip()
        aliases = self.cfg.setdefault("aliases", {})
        if name:
            aliases[addr] = name
        else:
            aliases.pop(addr, None)
        save_config(self.cfg)
        self.render_recent()
        self.render_discovered()
        for v in self.viewers:
            if v.address == addr:
                v.update_title()
        shown = self.display_name(addr)
        self.set_status(f"Renamed {addr} to “{shown}”." if name else f"Reset name for {addr} to “{shown}”.")

    def card_menu(self, e, addr):
        m = tk.Menu(self.root, tearoff=0)
        m.add_command(label="Connect", command=lambda: self.connect(addr))
        m.add_command(label="Rename…", command=lambda: self.rename_desk(addr))
        m.add_command(label="Forget saved password", command=lambda: self.set_saved_password(addr, None))
        m.add_separator()
        m.add_command(label="Remove from recent", command=lambda: self.remove_recent(addr))
        m.tk_popup(e.x_root, e.y_root)

    def find_recent(self, addr):
        return next((r for r in self.cfg["recent"] if r["addr"] == addr), None)

    def saved_password(self, addr):
        r = self.find_recent(addr)
        if r and r.get("pw"):
            try:
                return unprotect_str(r["pw"])
            except Exception:
                return None
        return None

    def set_saved_password(self, addr, pw):
        r = self.find_recent(addr)
        if r:
            r["pw"] = protect_str(pw) if pw else None
            save_config(self.cfg)
            self.render_recent()

    def remove_recent(self, addr):
        self.cfg["recent"] = [r for r in self.cfg["recent"] if r["addr"] != addr]
        save_config(self.cfg)
        try:
            os.remove(self.thumb_path(addr))
        except Exception:
            pass
        self.render_recent()

    # ------------------------------------------------------------- hosting
    def update_host_ui(self, text):
        connected = bool(self.host and self.host.conn)
        if not self.host:
            color = GREY
        elif connected:
            color = RED
        else:
            color = GREEN
        self.host_status.configure(text=text)
        self.host_dot.itemconfigure(self.host_dot_id, fill=color)
        if connected:
            self.session_box.pack(fill=tk.X, after=self.host_btn)
            self.set_status(f"Remote session active: {self.host.peer} is controlling this desk.", RED)
        else:
            self.session_box.pack_forget()
            if self.host:
                self.set_status("Superdesk ready. Waiting for incoming connections.")

    def start_host(self):
        if self.host:
            return
        pw = self.pw_var.get().strip()
        if len(pw) < 6:
            messagebox.showwarning(APP_NAME, "Please use a password of at least 6 characters.")
            self.update_host_ui("Offline — click Start Hosting to allow remote access.")
            return
        self.save_password()
        try:
            self.host = HostServer(self.cfg["port"], pw, self.ui_call, self.update_host_ui)
            self.host.start()
        except OSError as e:
            self.host = None
            self.update_host_ui("Offline — click Start Hosting to allow remote access.")
            messagebox.showerror(APP_NAME, f"Could not start hosting (ports {self.cfg['port']}–"
                                           f"{self.cfg['port'] + 19} are all unavailable):\n{e}")
            return
        self.host_btn.configure(text="■  Stop Hosting")
        self.host_btn.set_colors("#F1F1F1", "#E4E4E4", TEXT)
        self.refresh_address()
        if self.host.port != self.cfg["port"]:
            self.set_status(f"Port {self.cfg['port']} was busy, using port {self.host.port} instead.")

    def stop_host(self):
        if not self.host:
            return
        self.host.stop()
        self.host = None
        self.host_btn.configure(text="▶  Start Hosting")
        self.host_btn.set_colors(RED, RED_HOVER, "white")
        self.refresh_address()
        self.update_host_ui("Offline — click Start Hosting to allow remote access.")
        self.set_status("Hosting stopped.", GREY)

    def toggle_host(self):
        if self.host:
            self.stop_host()
        else:
            self.start_host()

    def kick(self):
        if self.host:
            self.host.disconnect()

    def host_send(self):
        if self.host and self.host.conn:
            paths = filedialog.askopenfilenames(title="Send files to the viewer")
            if paths:
                self.host.send_items_to_viewer(collect_drop_files(paths))

    def on_host_drop(self, paths):
        if not (self.host and self.host.conn):
            self.set_status("No viewer connected — open a session or wait for a viewer to drop files.", MUTED)
            return
        items = collect_drop_files(paths)
        if not items:
            self.set_status("Dropped folder is empty.", MUTED)
            return
        if self.host.send_items_to_viewer(items):
            self.set_status(f"Sending {len(items)} file(s) to {self.host.peer}…")

    # ---------------------------------------------------------- connecting
    def connect(self, addr=None, password=None, remember=None, error=None):
        if self.connecting:
            return
        addr = (addr or self.addr_entry.value()).strip()
        if not addr:
            self.addr_entry.focus_set()
            self.set_status("Enter the address of the remote PC first.", RED)
            return
        self.addr_entry.set_value(addr)
        if password is None:
            saved = None if error else self.saved_password(addr)
            if saved:
                password, remember = saved, None
            else:
                res = PasswordDialog(self.root, addr, error).result
                if not res:
                    return
                password, remember = res
        host, port = addr, DEFAULT_PORT
        if ":" in addr:
            host, p = addr.rsplit(":", 1)
            try:
                port = int(p)
            except ValueError:
                self.set_status("Invalid port in address.", RED)
                return
        self.connecting = True
        self.connect_btn.set_enabled(False)
        self.connect_btn.configure(text="Connecting…")
        self.set_status(f"Connecting to {addr}…", "#F39C12")

        def work():
            try:
                conn, info = viewer_connect(host, port, password)
                self.ui_call(lambda: self.on_connected(conn, info, addr, password, remember))
            except PermissionError as e:
                msg = str(e)
                self.ui_call(lambda: self.on_connect_failed(addr, msg, wrong_pw=True))
            except Exception as e:
                msg = str(e) or e.__class__.__name__
                self.ui_call(lambda: self.on_connect_failed(addr, msg))

        threading.Thread(target=work, daemon=True).start()

    def _connect_done(self):
        self.connecting = False
        self.connect_btn.set_enabled(True)
        self.connect_btn.configure(text="Connect  ➜")

    def on_connected(self, conn, info, addr, password, remember):
        self._connect_done()
        r = self.find_recent(addr) or {"addr": addr}
        r["name"] = info.get("name", addr)
        r["time"] = time.time()
        if remember is True:
            r["pw"] = protect_str(password)
        elif remember is False:
            r["pw"] = None
        self.cfg["recent"] = ([r] + [x for x in self.cfg["recent"] if x["addr"] != addr])[:MAX_RECENT]
        save_config(self.cfg)
        self.render_recent()
        shown = self.display_name(addr, r["name"])
        self.set_status(f"Connected to {shown} ({addr}).")
        self.viewers.append(ViewerWindow(self, conn, info, addr))

    def on_connect_failed(self, addr, msg, wrong_pw=False):
        self._connect_done()
        if wrong_pw:
            self.set_status("Wrong password.", RED)
            self.connect(addr, error="Wrong password — please try again.")
        else:
            self.set_status(f"Could not connect to {addr}: {msg}", RED)
            messagebox.showerror(APP_NAME, f"Could not connect to {addr}.\n\n{msg}\n\n"
                                           "Check that Superdesk is hosting on the other PC, the address is "
                                           "correct, and the firewall allows it.")

    def viewer_closed(self, v):
        if v in self.viewers:
            self.viewers.remove(v)
        self.set_status("Session ended. Superdesk ready to connect.")

    def quit(self):
        self.disc_running = False
        if self.disc_sock:
            try:
                self.disc_sock.close()
            except Exception:
                pass
        for v in list(self.viewers):
            v.close()
        if self.host:
            self.host.stop()
        self.root.destroy()

    def run(self):
        self.root.mainloop()


if __name__ == "__main__":
    App(startup="--startup" in sys.argv).run()
