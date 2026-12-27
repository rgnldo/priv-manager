"""Packaged entry point; privileged/network operations remain explicit."""
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))


def main():
    # Finder has no terminal. Keep diagnostic/session output in a private log.
    if sys.platform == "darwin" and getattr(sys, "frozen", False) and len(sys.argv) == 1:
        directory = Path.home() / "Library/Logs/priv-manager"
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory.chmod(0o700)
        fd = os.open(directory / "session.log",
                     os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.fchmod(fd, 0o600)
        output = os.fdopen(fd, "a", buffering=1)
        sys.stdout = sys.stderr = output
    import priv_manager
    try:
        priv_manager.main()
    except priv_manager.Problem as error:
        print(str(error), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
