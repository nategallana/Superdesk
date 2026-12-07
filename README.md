# Superdesk

Personal remote desktop app for Windows with **no time limits**, **two-way file transfer**, and **end-to-end AES-256-GCM encryption** — built in Python with an AnyDesk-inspired interface.

## Features
- Live remote desktop viewing with full mouse and keyboard control
- **Two-way clipboard sync** — copy text, images/screenshots, or files (`Ctrl+C`) on your PC and paste (`Ctrl+V`) straight onto the remote desktop (and copy text/images back)
- **Same Wi-Fi auto-discovery** — PCs hosting Superdesk on the same Wi-Fi automatically appear under **Discovered on this Wi-Fi** for one-click connecting
- Built-in **Remote File Manager** (browse drives, download files, upload to any folder), quick **Send Files**, and **Drag & Drop** files/folders directly onto the remote window, File Manager, or host window
- End-to-end **AES-256-GCM** encryption derived from your access password (PBKDF2-SHA256)
- Recent sessions grid with saved thumbnails, **custom desk renaming**, and optional remembered passwords (encrypted with Windows DPAPI)
- Automatic port fallback starting at TCP **7171** (avoids conflicting with AnyDesk on port 7070)
- Automatic hosting on launch (ready for incoming connections immediately), plus optional launch-at-Windows-startup for unattended access
- Single portable `Superdesk.exe` — no installer or Python required on target PCs

## Quick Start

1. Build or copy `dist\Superdesk.exe` onto **both** Windows PCs and double-click it.
2. **On the PC you want to control (Host):**
   - Superdesk starts hosting automatically as soon as it opens (allow access if Windows Firewall prompts you).
   - Look at the **This Desk** sidebar on the left for your address and password.
   - Optional: click **☰ → Settings** and enable **Launch Superdesk when Windows starts** for unattended access after a reboot.
3. **On the PC you control from (Viewer):**
   - Enter the host's address in the top **Enter Remote Address** bar and click **Connect ➜**.
   - Enter the password when prompted (tick **Remember password** for one-click reconnects from **Recent Sessions**).

## File Transfer
- **Drag & Drop:** drag files or folders from Windows Explorer straight onto the remote session window (saves to `Downloads\Superdesk Received`), onto the **Remote File Manager** (uploads into the open folder), or onto the host window while a viewer is connected.
- **📁 File Manager** (session toolbar): browse the remote PC's drives, download files, or upload into any folder.
- **⬆ Send Files** (session toolbar): quickly send files to the remote PC's `Downloads\Superdesk Received`.
- **⬆ Send file to viewer** (host sidebar): push files from the host to the connected viewer.

## Connecting Over the Internet
- **Same Wi-Fi / LAN:** use the local IP shown under **YOUR ADDRESS** (e.g., `192.168.1.20`).
- **Different networks (recommended):** install [Tailscale](https://tailscale.com/) (free for personal use) on both PCs, sign in with the same account, and connect using the host's Tailscale IP (`100.x.x.x`) — no router port forwarding needed.
- **Alternative:** forward TCP port `7171` on the host's router and connect to your public IP (use a strong password).

## Build from Source

```bat
build.bat
```

Or manually:

```bash
pip install -r requirements.txt
python make_icon.py
pyinstaller --noconfirm --onefile --windowed --name Superdesk --icon icon.ico superdesk.py
```

The standalone executable is created at `dist\Superdesk.exe`.

## Tech Stack
- **Language:** Python 3.12
- **UI:** Tkinter (`tkinter` / `ttk`)
- **Screen capture:** `mss` + `Pillow`
- **Input injection:** `pynput`
- **Encryption:** `cryptography` (AES-256-GCM + PBKDF2-HMAC-SHA256)
- **Packaging:** `PyInstaller`

## Notes & Limitations
- Shares the primary monitor.
- Windows protects the lock screen and admin (UAC) prompts from screen capture; the session stays alive and resumes automatically once dismissed.
- `Ctrl+Alt+Del` and `Alt+Tab` are captured by the local OS.
