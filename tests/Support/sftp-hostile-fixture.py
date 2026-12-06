#!/usr/bin/env python3
"""Disposable loopback-only OpenSSH external SFTP subsystem for CI fault injection.

No network access or arbitrary shell interaction. 'oversize' advertises an
oversized SFTP frame following an ordinary VERSION handshake. 'delay-write'
proxies the real local OpenSSH sftp-server but holds WRITE STATUS responses
after the remote operation has already been dispatched. 'delay-read' holds the
first actual READ DATA response for 13 seconds. 'unexpected-ids' proxies
metadata/open but injects many legal-length responses with unissued IDs after
its first READ, reproducing phpseclib's private requestBuffer growth.
"""
import os
import glob
import stat
import struct
import subprocess
import sys
import threading
import time


def read_exact(file, count):
    result = bytearray()
    while len(result) < count:
        chunk = file.read(count - len(result))
        if not chunk:
            return None
        result.extend(chunk)
    return bytes(result)


def read_frame(file):
    header = read_exact(file, 4)
    if header is None:
        return None
    (count,) = struct.unpack(">I", header)
    if count < 1 or count > 1024 * 1024:
        return None
    body = read_exact(file, count)
    if body is None:
        return None
    return header + body


def write_frame(file, frame):
    file.write(frame)
    file.flush()


def oversized():
    start = read_frame(sys.stdin.buffer)
    if start is None or start[4] != 1:
        return
    # Valid SFTP v3 VERSION response, before request IDs are switched on.
    write_frame(sys.stdout.buffer, struct.pack(">IBI", 5, 2, 3))
    request = read_frame(sys.stdin.buffer)
    if request is None:
        return
    # Advertise an impossible SFTP response length, then attempt to deliver
    # the claimed payload. The client must reject BEFORE accumulating it.
    try:
        sys.stdout.buffer.write(struct.pack(">I", 8 * 1024 * 1024))
        sys.stdout.buffer.flush()
        data = b"\x65" + b"R" * 32767
        for _ in range(256):
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
    except (BrokenPipeError, ConnectionResetError):
        return


def delayed_response(read=False):
    server = subprocess.Popen(
        ["/usr/lib/openssh/sftp-server"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        bufsize=0,
    )
    requests = set()
    lock = threading.Lock()
    marker = os.path.expanduser("~/.mcp-sftp-delay-write-observed")
    request_type, response_type = (5, 103) if read else (6, 101)
    delay_once = False

    def forward_requests():
        try:
            while True:
                packet = read_frame(sys.stdin.buffer)
                if packet is None:
                    break
                if len(packet) >= 9 and packet[4] == request_type:
                    with lock:
                        requests.add(packet[5:9])
                    if not read:
                        with open(marker, "wb") as event:
                            event.write(b"write-received")
                write_frame(server.stdin, packet)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                server.stdin.close()
            except OSError:
                pass

    worker = threading.Thread(target=forward_requests, daemon=True)
    worker.start()
    try:
        while True:
            packet = read_frame(server.stdout)
            if packet is None:
                break
            if len(packet) >= 9 and packet[4] == response_type:
                with lock:
                    delayed = packet[5:9] in requests
                if delayed and (not read or not delay_once):
                    # READ DATA deliberately exceeds the legacy 12s wait.
                    # WRITE STATUS retains the original fault for the short
                    # absolute-deadline and unknown-effect regression.
                    time.sleep(13 if read else 12)
                    delay_once = True
            write_frame(sys.stdout.buffer, packet)
    except (BrokenPipeError, OSError):
        pass
    finally:
        try:
            server.terminate()
        except OSError:
            pass


def unexpected_ids():
    server = subprocess.Popen(
        ["/usr/lib/openssh/sftp-server"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        bufsize=0,
    )
    injection_started = threading.Event()
    output_lock = threading.Lock()

    def forward_requests():
        try:
            while True:
                packet = read_frame(sys.stdin.buffer)
                if packet is None:
                    break
                if packet[4] == 5:  # SSH_FXP_READ
                    if not injection_started.is_set():
                        injection_started.set()
                        # Every injected response is *individually valid*
                        # (~64KiB), but all response IDs were never issued
                        # by the client. A dependency buffering these private
                        # packets without a connection-level budget will grow.
                        payload = b'Q' * 65536
                        for i in range(96):
                            response = struct.pack(
                                ">IBII", 9 + len(payload), 103, 0x60000000 + i, len(payload)
                            ) + payload
                            with output_lock:
                                write_frame(sys.stdout.buffer, response)
                    # Withhold the real READ reply entirely.
                    continue
                write_frame(server.stdin, packet)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            try:
                server.stdin.close()
            except OSError:
                pass

    worker = threading.Thread(target=forward_requests, daemon=True)
    worker.start()
    try:
        while True:
            packet = read_frame(server.stdout)
            if packet is None:
                break
            with output_lock:
                write_frame(sys.stdout.buffer, packet)
    except (BrokenPipeError, ConnectionResetError, OSError):
        pass
    finally:
        try:
            server.terminate()
        except OSError:
            pass


def observe_first_write():
    server = subprocess.Popen(
        ["/usr/lib/openssh/sftp-server"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        bufsize=0,
    )
    marker = os.path.expanduser("~/.mcp-sftp-first-write-mode")
    seen = False

    def forward_requests():
        nonlocal seen
        try:
            while True:
                packet = read_frame(sys.stdin.buffer)
                if packet is None:
                    break
                if not seen and len(packet) > 9 and packet[4] == 6:  # SSH_FXP_WRITE
                    seen = True
                    candidates = glob.glob(
                        os.path.expanduser("~/.mcp-stream-watch-private/.gateway-stream-*.tmp")
                    )
                    if len(candidates) == 1:
                        state = os.lstat(candidates[0])
                        observed = f"{stat.S_IMODE(state.st_mode):04o} {state.st_uid}"
                    else:
                        observed = f"missing-or-ambiguous:{len(candidates)}"
                    with open(marker, "w", encoding="ascii") as event:
                        event.write(observed)
                write_frame(server.stdin, packet)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                server.stdin.close()
            except OSError:
                pass

    worker = threading.Thread(target=forward_requests, daemon=True)
    worker.start()
    try:
        while True:
            packet = read_frame(server.stdout)
            if packet is None:
                break
            write_frame(sys.stdout.buffer, packet)
    except (BrokenPipeError, OSError):
        pass
    finally:
        try:
            server.terminate()
        except OSError:
            pass


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("oversize", "delay-write", "delay-read", "unexpected-ids", "watch-first-write"):
        sys.exit(2)
    if sys.argv[1] == "oversize":
        oversized()
    elif sys.argv[1] == "delay-write":
        delayed_response()
    elif sys.argv[1] == "delay-read":
        delayed_response(read=True)
    elif sys.argv[1] == "unexpected-ids":
        unexpected_ids()
    else:
        observe_first_write()
