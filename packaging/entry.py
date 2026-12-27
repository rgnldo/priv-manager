"""Browser-first launcher with a private, authenticated background session."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import priv_manager as app

APP_ID = "priv-manager"


def server_command():
    if app.packaged():
        return [sys.executable]
    return [sys.executable, str(Path(__file__).resolve())]


def invoke_application(arguments):
    sys.argv = [sys.argv[0], *arguments]
    app.main()
    return 0


def interrupt_on_sigterm(_signum, _frame):
    # Uvicorn restores the previous handler and re-raises SIGTERM after a
    # graceful shutdown. Turning it into KeyboardInterrupt preserves the
    # original app's recovery path instead of letting the default handler
    # terminate the process before it restores owned TUN/DNS state.
    raise KeyboardInterrupt


def process_identity(pid):
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return None
    if sys.platform == "linux":
        identity = app.proc_identity(pid)
        if not identity:
            return None
        try:
            args = (Path("/proc") / str(pid) / "cmdline").read_bytes().split(b"\0")
        except OSError:
            return None
        return identity if b"--internal-server" in args else None
    if sys.platform == "darwin":
        result = subprocess.run(
            ["/bin/ps", "-p", str(pid), "-o", "uid=", "-o", "lstart=", "-o", "command="],
            capture_output=True, text=True, timeout=5, env=app.clean_env(),
        )
        fields = result.stdout.strip().split(maxsplit=6)
        if len(fields) != 7 or fields[0] != str(os.getuid()):
            return None
        if "--internal-server" not in fields[6].split():
            return None
        return {"pid": pid, "start": " ".join(fields[:6]), "command": fields[6]}
    return None


def load_state(path):
    try:
        state = json.loads(app.regular(path, 4096))
        if not isinstance(state, dict):
            return {}
        if not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{4,5}", state.get("origin", "")):
            return {}
        if not 1024 <= int(state["origin"].rsplit(":", 1)[1]) <= 65535:
            return {}
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", state.get("token", "")):
            return {}
        if not isinstance(state.get("identity"), dict):
            return {}
        return state
    except (OSError, ValueError, TypeError, app.Problem):
        return {}


def request_health(origin, token):
    try:
        request = urllib.request.Request(
            origin + "/api/health",
            headers={"Authorization": "Bearer " + token},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=2) as response:
            result = json.load(response)
        if (isinstance(result, dict) and result.get("ok") is True
                and result.get("app") == APP_ID
                and isinstance(result.get("pid"), int)):
            return result
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return {}


def health(state):
    if not state:
        return {}
    result = request_health(state["origin"], state["token"])
    if result and result.get("pid") == state["identity"].get("pid"):
        return result
    return {}


def stop_session(state):
    if not health(state):
        raise app.Problem("Não foi possível autenticar o painel. Nenhum processo foi encerrado.")
    identity = state["identity"]
    if process_identity(identity.get("pid")) != identity:
        raise app.Problem("A identidade do processo mudou. Nenhum processo foi encerrado.")
    # SIGTERM lets Uvicorn finish requests and the original finally blocks
    # restore owned TUN/DNS sessions. Never force-kill networking workers.
    os.kill(identity["pid"], signal.SIGTERM)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if process_identity(identity["pid"]) != identity:
            return
        time.sleep(0.1)
    raise app.Problem("Encerramento ainda em curso; nenhum SIGKILL foi enviado. Aguarde e tente --status.")

def require_network_recovered():
    root = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / APP_ID / "oci"
    pending = [name for name in ("transparent-tunnel.json", "dns-guard.json")
               if (root / name).exists() or (root / name).is_symlink()]
    if pending:
        raise app.Problem("Atualização interrompida: recuperação de TUN/DNS pendente. "
                          "Use --restore-tunnel/--restore-dns antes de abrir a nova versão.")


def start_session(directory, arguments):
    log_path = directory / "server.log"
    fd = os.open(log_path, os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    os.fchmod(fd, 0o600)
    offset = os.fstat(fd).st_size
    environment = app.clean_env()
    environment["PRIV_MANAGER_SESSION_LOG"] = str(log_path)
    # Source runs use the current (venv) interpreter. Do not let the child
    # replace itself through execve after launch: that changes its cmdline.
    environment["PRIV_MANAGER_ALPHA7_READY"] = "1"
    with os.fdopen(fd, "a") as log:
        child = subprocess.Popen(
            server_command() + ["--internal-server", "--no-browser", *arguments],
            stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            start_new_session=True, close_fds=True, env=environment,
        )
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        with log_path.open() as log:
            log.seek(offset)
            text = log.read()
        match = re.search(r"http://127\.0\.0\.1:([0-9]{4,5})/#([A-Za-z0-9_-]{43})", text)
        if match:
            origin, token = f"http://127.0.0.1:{match[1]}", match[2]
            result = request_health(origin, token)
            if result:
                # Use the PID reported by the authenticated server. Frozen
                # PyInstaller launchers can have a bootloader parent process.
                identity = process_identity(result["pid"])
                if identity:
                    state = {"origin": origin, "token": token, "identity": identity,
                             "read_only": "--read-only" in arguments,
                             "no_country": "--no-country" in arguments}
                    if health(state):
                        return state
        if child.poll() is not None:
            raise app.Problem(f"O painel não iniciou. Consulte o log privado: {log_path}")
        time.sleep(0.1)
    child.terminate()
    raise app.Problem(f"Inicialização excedeu o tempo limite. Consulte {log_path}")


def open_panel(path):
    # A local private redirect avoids exposing the token in browser argv.
    if sys.platform == "darwin":
        opener = "/usr/bin/open"
    elif app.portal_open(path):
        return
    else:
        opener = app.tool("xdg-open")
    if not opener:
        raise app.Problem(f"Navegador indisponível. Abra o arquivo privado: {path}")
    result = subprocess.run(
        [opener, str(path)], env=app.clean_env(), stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
    )
    if result.returncode:
        raise app.Problem(f"Não foi possível abrir o navegador. Abra: {path}")


def run_gracefully(arguments):
    previous = signal.signal(signal.SIGTERM, interrupt_on_sigterm)
    try:
        return invoke_application(arguments)
    except KeyboardInterrupt:
        return 130
    finally:
        signal.signal(signal.SIGTERM, previous)


def main():
    # Finder can pass a legacy process-serial-number argument on macOS.
    arguments = [arg for arg in sys.argv[1:] if not arg.startswith("-psn_")]
    if "--internal-server" in arguments:
        log_path = os.environ.get("PRIV_MANAGER_SESSION_LOG")
        if log_path:
            path = Path(log_path)
            app.private_dir(path.parent)
            fd = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.fchmod(fd, 0o600)
            sys.stdout = sys.stderr = os.fdopen(fd, "a", buffering=1)
        return run_gracefully([arg for arg in arguments if arg != "--internal-server"])
    foreground = "--foreground" in arguments
    if foreground:
        return run_gracefully([arg for arg in arguments if arg != "--foreground"])
    direct = {"--version", "--catalog", "--compatibility", "--dns-status",
              "--tunnel-status", "--proxy-status", "--restore-dns", "--restore-tunnel",
              "--restore-proxy", "--dns-guard-worker", "--tunnel-guard", "--install",
              "--prepare-engine", "--web-runtime"}
    if any(arg in direct for arg in arguments):
        return invoke_application(arguments)
    parser = argparse.ArgumentParser(description="priv-manager — painel local em segundo plano")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--serve", "--url", "--no-browser", action="store_true",
                         help="Inicia/reutiliza o painel e imprime o link privado local")
    actions.add_argument("--status", action="store_true", help="Estado sem expor o token")
    actions.add_argument("--stop", action="store_true", help="Encerramento normal e recuperação da sessão")
    parser.add_argument("--read-only", action="store_true")
    parser.add_argument("--no-country", action="store_true")
    parser.epilog = "Diagnósticos: --version, --catalog, --compatibility. Modo terminal: --foreground."
    args = parser.parse_args(arguments)
    app.refuse_root()
    directory = app.private_dir(
        Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / APP_ID,
    )
    state_path = directory / "session.json"
    redirect = directory / "open.html"
    fd = os.open(directory / "launcher.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = load_state(state_path) if state_path.exists() else {}
        status = health(state)
        if args.status:
            print(json.dumps(status or {"ok": False, "app": APP_ID}))
            return 0 if status else 1
        if args.stop:
            if status:
                stop_session(state)
            elif state and process_identity(state["identity"].get("pid")) == state["identity"]:
                raise app.Problem("Painel em recuperação ou sem resposta. Não será encerrado à força.")
            state_path.unlink(missing_ok=True)
            redirect.unlink(missing_ok=True)
            return 0
        upgrade_options = []
        if status and status.get("version") != app.VERSION:
            # AppManager replaces the AppImage, but the previous server lives
            # in its own persistent runtime. Shut it down through its verified
            # identity, then refuse to start if network recovery is pending.
            upgrade_options = (["--read-only"] if status.get("read_only") else []) + \
                              (["--no-country"] if state.get("no_country") else [])
            stop_session(state)
            require_network_recovered()
            state_path.unlink(missing_ok=True)
            redirect.unlink(missing_ok=True)
            status = {}
        if status:
            if args.read_only and not status.get("read_only"):
                raise app.Problem("O painel ativo permite alterações. Use --stop antes de abrir --read-only.")
            if args.no_country and not state.get("no_country"):
                raise app.Problem("O painel ativo permite consulta de país. Use --stop para mudar esse modo.")
        else:
            if state and process_identity(state["identity"].get("pid")) == state["identity"]:
                raise app.Problem("O painel existente não responde; consulte server.log antes de iniciar outro.")
            require_network_recovered()
            options = (["--read-only"] if args.read_only or "--read-only" in upgrade_options else []) + \
                      (["--no-country"] if args.no_country or "--no-country" in upgrade_options else [])
            state = start_session(directory, options)
            app.atomic_json(state_path, state)
        url = state["origin"] + "/#" + state["token"]
        app.atomic(redirect, '<!doctype html><meta charset="utf-8"><meta name="referrer" '
                   'content="no-referrer"><title>priv-manager</title><script>location.replace('
                   + json.dumps(url) + ')</script><a href="' + url + '">Abrir painel</a>')
    # Never print session tokens in the launcher's ordinary output.
    if args.serve:
        print(redirect.as_uri())
    else:
        open_panel(redirect)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (app.Problem, OSError, subprocess.TimeoutExpired) as error:
        print(f"priv-manager: {error}", file=sys.stderr)
        raise SystemExit(1)
    except KeyboardInterrupt:
        raise SystemExit(130)
