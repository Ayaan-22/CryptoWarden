"""Windows system tray controller using native Win32 APIs via ctypes."""

import ctypes
import os
import threading
from ctypes import wintypes

from src.utils.runtime import bundle_root

WM_USER = 0x0400
WM_TRAYICON = WM_USER + 20
WM_COMMAND = 0x0111
WM_CLOSE = 0x0010
WM_DESTROY = 0x0002
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002
NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004

MF_STRING = 0x00000000
MF_SEPARATOR = 0x00000800
TPM_RIGHTALIGN = 0x0008
TPM_BOTTOMALIGN = 0x0020
TPM_RETURNCMD = 0x0100

IMAGE_ICON = 1
LR_LOADFROMFILE = 0x00000010
LR_DEFAULTSIZE = 0x00000040
CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002

CMD_OPEN = 1001
CMD_COPY_KEY = 1002
CMD_TOGGLE_PAUSE = 1003
CMD_EXIT = 1004


def copy_to_clipboard(text):
    """Copy a string to the Windows clipboard."""
    if os.name != "nt" or not text:
        return False
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    encoded = (text + "\0").encode("utf-16-le")
    if not user32.OpenClipboard(None):
        return False
    try:
        user32.EmptyClipboard()
        handle = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(encoded))
        if not handle:
            return False
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            kernel32.GlobalFree(handle)
            return False
        ctypes.memmove(ptr, encoded, len(encoded))
        kernel32.GlobalUnlock(handle)
        return bool(user32.SetClipboardData(CF_UNICODETEXT, handle))
    finally:
        user32.CloseClipboard()


class TrayController:
    """Manages a Windows notification area icon and menu for CryptoWarden."""

    def __init__(
        self,
        tooltip="CryptoWarden 3.1",
        on_open=None,
        on_toggle_pause=None,
        on_exit=None,
        auth_token="",
    ):
        self.tooltip = str(tooltip)[:127]
        self.on_open = on_open
        self.on_toggle_pause = on_toggle_pause
        self.on_exit = on_exit
        self.auth_token = auth_token
        self.paused = False
        self._hwnd = None
        self._thread = None
        self._ready = threading.Event()
        self._stop_requested = False

    def start(self):
        if os.name != "nt" or self._thread is not None:
            return False
        self._thread = threading.Thread(target=self._run, name="cw-tray", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=2.0)
        return self._hwnd is not None

    def update_status(self, tooltip, paused=None):
        self.tooltip = str(tooltip)[:127]
        if paused is not None:
            self.paused = bool(paused)
        if os.name == "nt" and self._hwnd:
            self._notify(NIM_MODIFY)

    def stop(self):
        self._stop_requested = True
        if os.name == "nt" and self._hwnd:
            ctypes.windll.user32.PostMessageW(self._hwnd, WM_CLOSE, 0, 0)
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _notify(self, message, hicon=None):
        class NOTIFYICONDATAW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("hWnd", wintypes.HWND),
                ("uID", wintypes.UINT),
                ("uFlags", wintypes.UINT),
                ("uCallbackMessage", wintypes.UINT),
                ("hIcon", wintypes.HICON),
                ("szTip", wintypes.WCHAR * 128),
            ]

        data = NOTIFYICONDATAW()
        data.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        data.hWnd = self._hwnd
        data.uID = 1
        data.uFlags = NIF_MESSAGE | NIF_TIP | (NIF_ICON if hicon else 0)
        data.uCallbackMessage = WM_TRAYICON
        if hicon:
            data.hIcon = hicon
        data.szTip = self.tooltip
        ctypes.windll.shell32.Shell_NotifyIconW(message, ctypes.byref(data))

    def _show_menu(self):
        user32 = ctypes.windll.user32
        menu = user32.CreatePopupMenu()
        if not menu:
            return
        try:
            user32.AppendMenuW(menu, MF_STRING, CMD_OPEN, "Open Console Window")
            if self.auth_token:
                user32.AppendMenuW(menu, MF_STRING, CMD_COPY_KEY, "Copy Access Key")
            pause_label = "Resume Monitoring" if self.paused else "Pause Monitoring"
            user32.AppendMenuW(menu, MF_STRING, CMD_TOGGLE_PAUSE, pause_label)
            user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
            user32.AppendMenuW(menu, MF_STRING, CMD_EXIT, "Exit CryptoWarden")
            user32.SetMenuDefaultItem(menu, CMD_OPEN, False)
            pt = wintypes.POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            user32.SetForegroundWindow(self._hwnd)
            cmd = user32.TrackPopupMenu(
                menu,
                TPM_RIGHTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD,
                pt.x,
                pt.y,
                0,
                self._hwnd,
                None,
            )
            if cmd == CMD_OPEN and self.on_open:
                self.on_open()
            elif cmd == CMD_COPY_KEY and self.auth_token:
                copy_to_clipboard(self.auth_token)
            elif cmd == CMD_TOGGLE_PAUSE and self.on_toggle_pause:
                self.on_toggle_pause()
            elif cmd == CMD_EXIT and self.on_exit:
                self.on_exit()
        finally:
            user32.DestroyMenu(menu)

    def _run(self):
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        LRESULT = ctypes.c_ssize_t
        WNDPROC = ctypes.WINFUNCTYPE(
            LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
        )

        class WNDCLASSEXW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.UINT),
                ("style", wintypes.UINT),
                ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HANDLE),
                ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
                ("hIconSm", wintypes.HICON),
            ]

        user32.DefWindowProcW.argtypes = [
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
        ]
        user32.DefWindowProcW.restype = LRESULT

        def wndproc(hwnd, msg, wparam, lparam):
            if msg == WM_TRAYICON:
                if lparam == WM_LBUTTONDBLCLK and self.on_open:
                    self.on_open()
                elif lparam == WM_RBUTTONUP:
                    self._show_menu()
                return 0
            if msg == WM_CLOSE:
                user32.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                self._notify(NIM_DELETE)
                user32.PostQuitMessage(0)
                return 0
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        self._wndproc = WNDPROC(wndproc)
        hinst = kernel32.GetModuleHandleW(None)
        class_name = f"CryptoWardenTray_{os.getpid()}"
        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = self._wndproc
        wc.hInstance = hinst
        wc.lpszClassName = class_name
        atom = user32.RegisterClassExW(ctypes.byref(wc))
        if not atom:
            self._ready.set()
            return
        try:
            self._hwnd = user32.CreateWindowExW(
                0, class_name, "CryptoWardenTray", 0, 0, 0, 0, 0, None, None, hinst, None
            )
            if not self._hwnd:
                self._ready.set()
                return
            ico_path = bundle_root() / "assets" / "cryptowarden.ico"
            hicon = None
            if ico_path.is_file():
                hicon = user32.LoadImageW(
                    None, str(ico_path), IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE
                )
            if not hicon:
                hicon = user32.LoadIconW(None, ctypes.cast(32518, wintypes.LPCWSTR))
            self._notify(NIM_ADD, hicon=hicon)
            self._ready.set()
            msg = wintypes.MSG()
            while (
                not self._stop_requested and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0
            ):
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            self._hwnd = None
            user32.UnregisterClassW(class_name, hinst)
