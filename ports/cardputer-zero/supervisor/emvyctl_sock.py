#!/usr/bin/env python3
"""Cliente CLI de prueba del supervisor `emvyd` (sin UI, para validar el socket).

Uso:
  emvyctl_sock.py <intent> [json-params] [--secs N]

Ejemplos:
  emvyctl_sock.py device.status
  emvyctl_sock.py fuzz.track.list
  emvyctl_sock.py card.capture '{"mode":"nfc"}' --secs 20
  emvyctl_sock.py emu.emv.start '{"source":"test"}' --secs 8
"""
import json
import os
import select
import socket
import sys
import time


def sock_path() -> str:
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    d = os.path.join(xdg, "emvy-zero") if xdg else f"/tmp/emvy-zero-{os.getuid()}"
    return os.path.join(d, "supervisor.sock")


def main() -> int:
    args = sys.argv[1:]
    secs = 5.0
    if "--secs" in args:
        i = args.index("--secs")
        secs = float(args[i + 1])
        del args[i:i + 2]
    intent = args[0] if args else "device.status"
    params = json.loads(args[1]) if len(args) > 1 else {}
    msg = {"intent": intent, **params}

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sock_path())
    except OSError as e:
        print(f"no se pudo conectar a {sock_path()}: {e}", file=sys.stderr)
        return 1
    s.sendall((json.dumps(msg) + "\n").encode())
    print(f">> {json.dumps(msg)}", file=sys.stderr)

    buf = b""
    deadline = time.time() + secs
    while time.time() < deadline:
        r, _, _ = select.select([s], [], [], 0.3)
        if not r:
            continue
        data = s.recv(65536)
        if not data:
            break
        buf += data
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                print(json.dumps(obj, ensure_ascii=False))
            except Exception:
                print("RAW:", line)
    s.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
