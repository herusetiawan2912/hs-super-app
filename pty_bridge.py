import fcntl
import os
import pty
import select
import signal
import struct
import sys
import termios


def set_winsize(fd, rows, cols):
    rows = max(5, min(500, int(rows)))
    cols = max(20, min(500, int(cols)))
    winsize = struct.pack("HHHH", rows, cols, 0, 0)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)


def main():
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: pty_bridge.py <cmd> [args...]\n")
        sys.exit(1)

    cmd = sys.argv[1:]
    init_cols = int(os.environ.get("TERM_COLS", "100") or "100")
    init_rows = int(os.environ.get("TERM_ROWS", "28") or "28")

    master_fd, slave_fd = pty.openpty()
    set_winsize(master_fd, init_rows, init_cols)

    pid = os.fork()
    if pid == 0:
        os.close(master_fd)
        try:
            os.close(3)
        except OSError:
            pass
        os.setsid()
        try:
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
        except OSError:
            pass
        os.dup2(slave_fd, 0)
        os.dup2(slave_fd, 1)
        os.dup2(slave_fd, 2)
        if slave_fd > 2:
            os.close(slave_fd)
        env = os.environ.copy()
        env.setdefault("TERM", "xterm-256color")
        env.setdefault("COLORTERM", "truecolor")
        try:
            os.execvp(cmd[0], cmd)
        except Exception as exc:
            sys.stderr.write(f"execvp failed: {exc}\n")
            os._exit(127)

    os.close(slave_fd)

    has_ctrl_fd = False
    try:
        os.fstat(3)
        has_ctrl_fd = True
    except OSError:
        has_ctrl_fd = False

    def cleanup_child(*_args):
        try:
            os.killpg(pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass

    signal.signal(signal.SIGTERM, cleanup_child)
    signal.signal(signal.SIGHUP, cleanup_child)

    ctrl_buf = b""
    watch_fds = [0, master_fd]
    if has_ctrl_fd:
        watch_fds.append(3)

    exit_code = 0
    try:
        while True:
            try:
                rlist, _, _ = select.select(watch_fds, [], [], 1.0)
            except InterruptedError:
                continue

            if master_fd in rlist:
                try:
                    data = os.read(master_fd, 8192)
                except OSError:
                    data = b""
                if not data:
                    break
                os.write(1, data)

            if 0 in rlist:
                try:
                    inp = os.read(0, 4096)
                except OSError:
                    inp = b""
                if not inp:
                    break
                os.write(master_fd, inp)

            if has_ctrl_fd and 3 in rlist:
                try:
                    cdata = os.read(3, 1024)
                except OSError:
                    cdata = b""
                if not cdata:
                    watch_fds = [fd for fd in watch_fds if fd != 3]
                    has_ctrl_fd = False
                else:
                    ctrl_buf += cdata
                    while b"\n" in ctrl_buf:
                        line, ctrl_buf = ctrl_buf.split(b"\n", 1)
                        try:
                            parts = line.decode("ascii", "ignore").strip().split(",")
                            if len(parts) == 2:
                                cols_v = int(parts[0])
                                rows_v = int(parts[1])
                                set_winsize(master_fd, rows_v, cols_v)
                                os.killpg(pid, signal.SIGWINCH)
                        except Exception:
                            pass

            try:
                wpid, status = os.waitpid(pid, os.WNOHANG)
                if wpid == pid:
                    exit_code = os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else (status >> 8)
                    break
            except ChildProcessError:
                break
    finally:
        cleanup_child()
        try:
            os.close(master_fd)
        except OSError:
            pass
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
