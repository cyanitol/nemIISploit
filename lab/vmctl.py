#!/usr/bin/env python3
"""Minimal QEMU VM control via QMP/HMP: screenshot / type / key / mouse."""
import json
import socket
import sys
import time

SOCK = "qmp.sock"

SHIFTED = {
    "_": "minus", "+": "equal", "!": "1", "@": "2", "#": "3", "$": "4",
    "%": "5", "^": "6", "&": "7", "*": "8", "(": "9", ")": "0",
    ":": "semicolon", '"': "apostrophe", "<": "comma", ">": "dot",
    "?": "slash", "|": "backslash", "{": "bracket_left", "}": "bracket_right",
    "~": "grave_accent",
}
PLAIN = {
    " ": "spc", "\t": "tab", "\n": "ret", "-": "minus", "=": "equal",
    "[": "bracket_left", "]": "bracket_right", ";": "semicolon",
    "'": "apostrophe", "`": "grave_accent", "\\": "backslash",
    ",": "comma", ".": "dot", "/": "slash",
}


class VM:
    def __init__(self, sock=SOCK):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(sock)
        self.f = self.s.makefile("rw")
        json.loads(self.f.readline())
        self.cmd({"execute": "qmp_capabilities"})

    def cmd(self, obj):
        self.f.write(json.dumps(obj) + "\n")
        self.f.flush()
        while True:
            line = json.loads(self.f.readline())
            if "return" in line or "error" in line:
                return line

    def hmp(self, cmdline):
        return self.cmd({"execute": "human-monitor-command",
                         "arguments": {"command-line": cmdline}})

    def screenshot(self, path="/tmp/lab-screen.png"):
        return self.cmd({"execute": "screendump",
                         "arguments": {"filename": path, "format": "png"}})

    def key(self, *keys, hold=30):
        """Press a key combo, e.g. key('meta_l', 'r') or key('enter')."""
        self.hmp(f"sendkey {'-'.join(keys)} {hold}")
        time.sleep(0.05)

    def type(self, text, hold=25, delay=0.03):
        for ch in text:
            if ch.isalnum():
                self.key(f"shift-{ch.lower()}" if ch.isupper() else ch.lower(),
                         hold=hold)
            elif ch in SHIFTED:
                self.key(f"shift-{SHIFTED[ch]}", hold=hold)
            elif ch in PLAIN:
                self.key(PLAIN[ch], hold=hold)
            else:
                raise ValueError(f"cannot type {ch!r}")
            time.sleep(delay)

    def mouse_move(self, dx, dy):
        self.hmp(f"mouse_move {dx} {dy}")

    def mouse_button(self, mask):
        self.hmp(f"mouse_button {mask}")


if __name__ == "__main__":
    vm = VM()
    action = sys.argv[1]
    if action == "screenshot":
        print(vm.screenshot(sys.argv[2] if len(sys.argv) > 2 else "/tmp/lab-screen.png"))
    elif action == "key":
        vm.key(*sys.argv[2].split("+"))
        print("sent")
    elif action == "type":
        vm.type(sys.argv[2])
        print("typed")
    elif action == "mousemove":
        vm.mouse_move(int(sys.argv[2]), int(sys.argv[3]))
        print("moved")
    elif action == "mousebutton":
        vm.mouse_button(int(sys.argv[2]))
        print("button")
