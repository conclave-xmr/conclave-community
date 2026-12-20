"""Host-only dispatcher. Pass only bounded, validated probe messages."""
import select
import signal
import subprocess
import sys
import uuid

import fixture


def remove(names):
    subprocess.run(["docker", "rm", "-f", *names], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=20, check=True)


def remaining(names):
    filters = [arg for name in names for arg in ("--filter", f"name=^/{name}$")]
    result = subprocess.run(["docker", "ps", "--all", "--quiet", *filters], timeout=10,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
    return bool(result.stdout.strip())


def cleanup(names, workers):
    if not names:
        return
    try:
        remove(names)
    except (OSError, subprocess.SubprocessError):
        # A failed or timed out removal does not tell us which names remain.
        pass
    finally:
        failed = False
        for worker in workers:
            try:
                if worker.poll() is None:
                    worker.kill()
                worker.wait(timeout=5)
            except (OSError, subprocess.SubprocessError):
                failed = True
    # A client may still have been creating its container during the first rm.
    if remaining(names):
        remove(names)
        if remaining(names):
            raise RuntimeError("container cleanup failed")
    if failed:
        raise RuntimeError("client cleanup failed")


def run_isolated(case: str, negative: bool) -> int:
    if case not in ("offline-probe", "offline-adapter", "hybrid") or (negative and case != "hybrid"):
        return 2
    workers = []
    names = []
    launching = False
    interrupted = False

    def interrupt(signum, frame):
        nonlocal interrupted
        # Never abandon a newly spawned client before recording its handle.
        if launching:
            interrupted = True
        else:
            raise TimeoutError()

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGALRM):
        signal.signal(sig, interrupt)
    signal.alarm(900)
    stage = "startup"
    hybrid_done = False
    try:
        for role in ("online", "offline"):
            names.append("probe-" + uuid.uuid4().hex)
            launching = True
            workers.append(subprocess.Popen([
                "docker", "run", "--rm", "-i", "--name", names[-1], "--network", "none",
                "--log-driver", "none", "--tmpfs", "/run/conclave:mode=0700,uid=1000,gid=1000",
                "conclave-regtest", ("hybrid-" if case == "hybrid" else "") + role
                + ("-adapter" if case == "offline-adapter" else ""),
                *(["--negative-control"] if negative else []),
            ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL))
            launching = False
            if interrupted:
                raise TimeoutError()
        if case == "hybrid":
            stage = "hybrid"
            import hybrid
            hybrid.run(*workers, negative)
            hybrid_done = True
            return int(negative)
        online, offline = workers
        for stage, outbound, inbound in fixture.FLOW:
            for source, target, schema in [(online, offline, outbound), (offline, online, inbound)]:
                ready, _, _ = select.select([source.stdout, target.stdout], [], [], 120)
                if source.stdout not in ready:
                    raise RuntimeError("peer stalled or exited")
                frame = source.stdout.readline(fixture.MAX_LINE + 1)
                fixture.message(frame, stage, schema)
                if stage == "proposal" and source is offline:
                    # Wait for clean trace completion before permitting submission.
                    if offline.stdout.read(1) or offline.wait(timeout=20):
                        raise RuntimeError("offline audit")
                    print("isolation controls and signer trace passed", flush=True)
                target.stdin.write(frame)
                target.stdin.flush()
            print(f"{stage} passed", flush=True)
        stage = "verification and submission"
        if online.stdout.read(1) or online.wait(timeout=20):
            raise RuntimeError("online worker")
        print("confirmed payments=1")
        return 0
    except Exception as exc:
        print(f"{stage} failed ({type(exc).__name__})", file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        cleanup(names, workers)
        if hybrid_done:
            print("clean shutdown and container cleanup", flush=True)
            if negative:
                print("timeout: handoff withheld", file=sys.stderr, flush=True)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "--negative-control"):
        raise SystemExit(2)
    raise SystemExit(run_isolated(sys.argv[1], len(sys.argv) == 3))
