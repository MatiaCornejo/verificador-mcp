"""Presupuesto monotónico común a las lecturas y los adaptadores de un check."""
import contextvars
import os
import signal
import subprocess
import threading
import time

deadline = contextvars.ContextVar("deadline", default=float("inf"))


class Expired(RuntimeError):
    pass


def remaining(limit=float("inf")):
    left = deadline.get() - time.monotonic()
    if left <= 0:
        raise Expired()
    return min(left, limit)


def bounded_process(argv, timeout, cwd, env, maximum):
    """Acotar ambos canales durante la lectura. Nunca almacenar stderr del objetivo."""
    end = time.monotonic() + remaining(timeout)
    output = bytearray()
    exceeded = threading.Event()
    proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False,
                            start_new_session=os.name == "posix")

    def consume(stream, cap, retain):
        count = 0
        try:
            with stream:
                while True:
                    part = stream.read1(min(65536, cap + 1 - count))
                    if not part:
                        return
                    count += len(part)
                    if count > cap:
                        exceeded.set()
                        return
                    if retain:
                        output.extend(part)
        except OSError:
            exceeded.set()

    threads = [threading.Thread(target=consume, args=args, daemon=True)
               for args in [(proc.stdout, maximum, True), (proc.stderr, 65536, False)]]
    try:
        for thread in threads:
            thread.start()
        while proc.poll() is None or any(t.is_alive() for t in threads):
            if exceeded.wait(0.01):
                raise OverflowError("salida de proceso demasiado grande")
            if time.monotonic() >= end:
                raise subprocess.TimeoutExpired(argv, timeout)
        if exceeded.is_set():
            raise OverflowError("salida de proceso demasiado grande")
        return subprocess.CompletedProcess(argv, proc.returncode, bytes(output), b"")
    finally:
        if proc.poll() is None or any(t.is_alive() for t in threads):
            try:
                if os.name == "posix":
                    os.killpg(proc.pid, signal.SIGKILL)
                else:
                    proc.kill()
            except ProcessLookupError:
                pass
        proc.wait()
        for thread in threads:
            if thread.ident is not None:
                thread.join(timeout=0.25)

