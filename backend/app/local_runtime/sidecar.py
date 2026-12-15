"""
[INPUT]: Uses the desktop profile, canonical data root, inherited broker bootstrap, and the activation request for paired startup.
[OUTPUT]: Serves the desktop app on loopback, including macOS paired recovery mode, or runs fixed offline maintenance modes.
[POS]: Entrypoint for the packaged worker. Native launches are bound to the supervisor's lifetime.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import os
import socket
import sys
from collections.abc import Callable
from contextlib import redirect_stdout
from typing import TextIO


def _serve(
    startup_stream: TextIO, *, recovered_workspace: bool, paired_recovery_workspace: bool = False,
    shutdown_requested: Callable[[], bool] | None = None,
) -> int:
    from app.local_runtime.broker_session import BootstrapError, read_bootstrap

    if sys.stdin is None:
        return 1
    activation = None
    if paired_recovery_workspace:
        from app.local_runtime.paired_rollback.startup_activation import read_paired_recovery_activation
        from app.local_runtime.recovery_open import RecoveryOpenError

        try:
            activation = read_paired_recovery_activation(sys.stdin.buffer)
        except RecoveryOpenError:
            return 1
    try:
        session = read_bootstrap(sys.stdin.buffer)
    except BootstrapError:
        return 1
    if shutdown_requested is not None and shutdown_requested():
        return 0

    from uvicorn import Config, Server

    from app.main import _create_desktop_app

    app = _create_desktop_app(
        session, recovered_workspace=recovered_workspace, paired_recovery_activation=activation,
    )

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]

        class SidecarServer(Server):
            rejected_paired_startup = False

            async def on_tick(self, counter: int) -> bool:
                if shutdown_requested is not None and shutdown_requested():
                    self.should_exit = True
                return await super().on_tick(counter)

            async def startup(self, sockets: list[socket.socket] | None = None) -> None:
                await super().startup(sockets=sockets)
                if paired_recovery_workspace and app.state.workspace is None:
                    self.rejected_paired_startup = True
                    self.should_exit = True
                    return
                if self.started:
                    print(
                        json.dumps(
                            {
                                "type": "drishtinet-sidecar-v2",
                                "pid": os.getpid(),
                                "port": port,
                                "generation": session.generation,
                            }
                        ),
                        file=startup_stream,
                        flush=True,
                    )

        config = Config(
            app,
            host="127.0.0.1",
            port=port,
            workers=1,
            proxy_headers=False,
            reload=False,
            loop="asyncio",
            http="h11",
            ws="none",
            lifespan="on",
            access_log=False,
            # Uvicorn's lifespan error tracebacks can include filesystem paths.
            log_level="critical",
        )
        server = SidecarServer(config)
        server.run(sockets=[listener])
        return 0 if server.started and not server.rejected_paired_startup else 1


def main() -> int:
    args = sys.argv[1:]
    if args == ["--model-smoke"]:
        from app.local_runtime.sidecar_model_smoke import main as model_smoke

        return model_smoke()
    if args[:1] == ["--evaluate-forecast"]:
        from ml_engine.evaluation_cli import main as evaluate

        return evaluate(args[1:])
    backup = args in (["--backup-export"], ["--backup-recover"])
    legacy_import = sys.platform == "darwin" and args == ["--import-legacy-copy"]
    capture = sys.platform == "darwin" and args == ["--capture-rollback-set"]
    verify = sys.platform == "darwin" and args == ["--verify-rollback-set"]
    inspect_set = sys.platform == "darwin" and args == ["--inspect-rollback-set"]
    replay = sys.platform == "darwin" and args == ["--replay-rollback-set"]
    verify_installer = sys.platform == "darwin" and args == ["--verify-rollback-installer"]
    recovered_workspace = args == ["--recovered-workspace"]
    paired_recovery_workspace = sys.platform == "darwin" and args == ["--paired-recovery-workspace"]
    if args and not (
        backup or legacy_import or capture or verify or inspect_set or replay or verify_installer
        or recovered_workspace or paired_recovery_workspace
    ):
        print("Invalid engine launch mode.", file=sys.stderr)
        return 2

    startup_stream = sys.stdout

    def launch_failure(status: int, message: str | None = None) -> int:
        if verify or inspect_set or replay or verify_installer:
            try:
                startup_stream.buffer.write(b"ERROR\n")
                startup_stream.buffer.flush()
            except (AttributeError, OSError, ValueError):
                pass
            return 1
        if message is not None:
            print(message, file=sys.stderr)
        return status

    root = os.environ.get("DRISHTI_DESKTOP_DATA_ROOT", "")
    if os.environ.get("APP_ENV") != "desktop-release" or (not verify_installer and not root):
        return launch_failure(2, "Set APP_ENV=desktop-release and DRISHTI_DESKTOP_DATA_ROOT.")

    if not (verify_installer or paired_recovery_workspace):
        from app.local_runtime.paths import WorkspacePathError, WorkspacePaths

        try:
            paths = WorkspacePaths.from_root(root)
        except WorkspacePathError:
            return launch_failure(2, "DRISHTI_DESKTOP_DATA_ROOT must be a canonical absolute data root.")

    try:
        if sys.platform == "win32":
            from app.local_runtime.windows_parent_event import shutdown_probe

            if backup or recovered_workspace:
                return 2
            stop = shutdown_probe(os.environ.get("DRISHTI_SHUTDOWN_EVENT_HANDLE"))
            with redirect_stdout(sys.stderr):
                return _serve(startup_stream, recovered_workspace=False, shutdown_requested=stop)

        from app.local_runtime.orphan_watch import watch_parent

        raw_parent = os.environ.get("DRISHTI_SUPERVISOR_PID")
        if raw_parent is not None and (not raw_parent.isascii() or not raw_parent.isdecimal() or len(raw_parent) > 10):
            return launch_failure(2)
        parent = int(raw_parent) if raw_parent is not None else None
        if (verify_installer or inspect_set or replay or paired_recovery_workspace) and parent is None:
            return launch_failure(2)
        with redirect_stdout(sys.stderr), watch_parent(parent):
            if verify_installer:
                from app.local_runtime.paired_rollback.release_command import run_verify_installer

                return run_verify_installer(sys.stdin.buffer, startup_stream.buffer)
            if inspect_set:
                from app.local_runtime.paired_rollback.command import run_inspect

                return run_inspect(paths, sys.stdin.buffer, startup_stream.buffer)
            if replay:
                from app.local_runtime.paired_rollback.command import run_replay

                return run_replay(paths, sys.stdin.buffer, startup_stream.buffer)
            if capture or verify:
                from app.local_runtime.paired_rollback.command import run_capture, run_verify

                operation = run_verify if verify else run_capture
                return operation(paths, sys.stdin.buffer, startup_stream.buffer)
            if legacy_import:
                from app.local_runtime.backup_command import run_legacy_import

                return run_legacy_import(paths.root, sys.stdin.buffer, startup_stream.buffer)
            if backup:
                from app.local_runtime.backup_command import run_backup

                return run_backup(args[0], paths.root, sys.stdin.buffer, startup_stream.buffer)
            if _serve(
                startup_stream, recovered_workspace=recovered_workspace,
                paired_recovery_workspace=paired_recovery_workspace,
            ) == 0:
                return 0
    except KeyboardInterrupt:
        return launch_failure(1) if verify_installer else 130
    except (Exception, SystemExit):
        # Startup errors must not echo package or workspace paths.
        pass
    return launch_failure(1, "DrishtiNet sidecar failed.")


if __name__ == "__main__":
    raise SystemExit(main())
