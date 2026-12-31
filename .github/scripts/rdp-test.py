"""Verify end-to-end RDP desktop updates over the router on an isolated runner."""

import os
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from PIL import ImageGrab


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def run_test(stack, tmp, router, mode):
    env = dict(os.environ, HOME=str(tmp), XDG_CONFIG_HOME=str(tmp / "config"))
    children = []

    def start(*cmd, display=None, **kwargs):
        proc = subprocess.Popen(cmd, env=dict(env, DISPLAY=display or ""), **kwargs)
        stack.callback(stop, proc)
        children.append(proc)

    def wait_for(label, ready):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            for child in children:
                if child.poll() is not None:
                    raise RuntimeError(f"{child.args[0]} exited with {child.returncode}")
            if ready():
                print(label, flush=True)
                return
            time.sleep(0.1)
        raise TimeoutError(label)

    def screen():
        r, w = os.pipe()
        with os.fdopen(r) as output:
            with os.fdopen(w, "w"):
                start("Xvfb", "-displayfd", str(w), "-screen", "0", "800x600x24",
                      "-nolisten", "tcp", "-noreset", pass_fds=(w,))
            return ":" + str(int(output.readline()))

    remote, local = screen(), screen()
    cfg = tmp / "config.yaml"
    cfg.write_text("""rdp:
  listen: 127.0.0.1:13389
  routes:
    localhost: 127.0.0.1:13390
""")
    start(router, "-config", cfg)
    # A disposable local account for this virtual desktop only.
    password = secrets.token_hex(16)
    account = tmp / "test.sam"
    with account.open("wb") as out:
        subprocess.run(["winpr-hash3", "-u", "rdptest", "-p", password, "-f", "sam"],
                       stdout=out, check=True)
    start("freerdp-shadow-cli3", "/bind-address:127.0.0.1", "/port:13390",
          f"/sam-file:{account}", "-sec-rdp", "-sec-tls", display=remote)

    def listening():
        sockets = subprocess.check_output(["ss", "-Hlnt"], text=True)
        return all(f"127.0.0.1:{port} " in sockets for port in (13389, 13390))

    wait_for("RDP endpoints ready", listening)
    start("xfreerdp3", "/v:localhost:13389", "/u:rdptest", "/p:" + password,
          f"/sec:{mode}", "/cert:ignore", "/f", display=local)

    for channel, color in enumerate(("red", "green")):
        subprocess.run(["xsetroot", "-solid", color], env=dict(env, DISPLAY=remote), check=True)

        def rendered():
            pixel = ImageGrab.grab(xdisplay=local).getpixel((200, 200))
            return pixel[channel] > 100 and pixel[1-channel] < 40 and pixel[2] < 40

        wait_for(f"Received {color} desktop through RDP", rendered)


if __name__ == "__main__":
    for mode in ("nla", "ext"):
        print(f"Testing FreeRDP /sec:{mode}", flush=True)
        with tempfile.TemporaryDirectory() as folder, ExitStack() as processes:
            run_test(processes, Path(folder), sys.argv[1], mode)
