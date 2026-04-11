from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path


def stream_output(name: str, process: subprocess.Popen[str]) -> None:
    assert process.stdout is not None
    for line in process.stdout:
        print(f"[{name}] {line.rstrip()}")


def stop_process(process: subprocess.Popen[str] | None) -> None:
    if process is None or process.poll() is not None:
        return

    try:
        if os.name == "nt":
            process.send_signal(signal.CTRL_BREAK_EVENT)
            time.sleep(1)
    except Exception:
        pass

    if process.poll() is None:
        process.terminate()

    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()


def start_process(name: str, command: list[str], cwd: Path) -> subprocess.Popen[str]:
    creationflags = 0
    if os.name == "nt":
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP

    process = subprocess.Popen(
        command,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        creationflags=creationflags,
    )

    thread = threading.Thread(target=stream_output, args=(name, process), daemon=True)
    thread.start()
    return process


def main() -> int:
    parser = argparse.ArgumentParser(description="Run backend and frontend together.")
    parser.add_argument("--python", required=True, help="Python executable to use.")
    parser.add_argument("--npm", required=True, help="npm executable to use.")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    frontend = root / "frontend"

    backend_cmd = [args.python, "app.py"]
    frontend_cmd = [args.npm, "run", "dev"]

    print("Starting Obsidian Lens development stack")
    print(f"Backend:  {' '.join(backend_cmd)}")
    print(f"Frontend: {' '.join(frontend_cmd)}")
    print("Frontend URL: http://localhost:3000")
    print("Backend URL:  http://127.0.0.1:5000")

    backend = None
    frontend_process = None

    try:
        backend = start_process("backend", backend_cmd, root)
        time.sleep(1)
        frontend_process = start_process("frontend", frontend_cmd, frontend)

        while True:
            backend_code = backend.poll()
            frontend_code = frontend_process.poll()

            if backend_code is not None:
                print(f"Backend exited with code {backend_code}. Stopping frontend.")
                stop_process(frontend_process)
                return backend_code

            if frontend_code is not None:
                print(f"Frontend exited with code {frontend_code}. Stopping backend.")
                stop_process(backend)
                return frontend_code

            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping development stack...")
        stop_process(frontend_process)
        stop_process(backend)
        return 0
    finally:
        stop_process(frontend_process)
        stop_process(backend)


if __name__ == "__main__":
    sys.exit(main())
