"""Background job runner: every tool runs as a separate process with its output logged."""
from __future__ import annotations

import os
import queue
import signal
import subprocess
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .case import Case, now_iso
from .config import IS_WINDOWS

CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200


@dataclass
class Step:
    argv: list[str]
    label: str = ""
    cwd: str | None = None
    env: dict | None = None
    stdout_file: str | None = None      # capture stdout to this file (stderr still goes to the log)
    optional: bool = False              # failure doesn't fail the job
    ok_codes: tuple = (0,)


@dataclass
class Job:
    title: str
    module: str
    evidence: str | None
    outdir: Path
    steps: list = field(default_factory=list)      # Step or callable(job, log) -> None
    options: dict = field(default_factory=dict)
    on_done: Callable | None = None                # called with (job) after success
    id: int = 0
    proc: subprocess.Popen | None = None
    cancelled: bool = False
    result: dict = field(default_factory=dict)


class JobRunner:
    def __init__(self, workers: int = 2):
        self.case: Case | None = None
        self.q: "queue.Queue[Job]" = queue.Queue()
        self.active: dict[int, Job] = {}
        self.post_hooks: list = []          # called as hook(case, job_id) after a job finishes OK
        self._lock = threading.Lock()
        for _ in range(workers):
            threading.Thread(target=self._worker, daemon=True).start()

    def submit(self, job: Job, case: Case | None = None) -> int:
        case = case or self.case
        if not case:
            raise RuntimeError("No case open")
        job.outdir.mkdir(parents=True, exist_ok=True)
        log = job.outdir / "job.log"
        job.id = case.add_job(job.title, job.module, job.evidence, str(job.outdir), str(log), job.options)
        job._case = case
        with self._lock:
            self.active[job.id] = job
        self.q.put(job)
        return job.id

    def cancel(self, jid: int) -> bool:
        with self._lock:
            job = self.active.get(jid)
        if not job:
            return False
        job.cancelled = True
        if job.proc and job.proc.poll() is None:
            _kill_tree(job.proc)
        return True

    def _worker(self) -> None:
        while True:
            job = self.q.get()
            case: Case = job._case
            try:
                if job.cancelled:
                    case.update_job(job.id, status="cancelled", ended=now_iso())
                    continue
                self._run(job, case)
            except Exception:
                try:
                    with open(job.outdir / "job.log", "a", encoding="utf-8") as f:
                        f.write("\n[internal error]\n" + traceback.format_exc())
                    case.update_job(job.id, status="failed", ended=now_iso())
                except Exception:
                    pass
            finally:
                with self._lock:
                    self.active.pop(job.id, None)

    def _run(self, job: Job, case: Case) -> None:
        case.update_job(job.id, status="running", started=now_iso())
        case.log("JOB STARTED", f"#{job.id} {job.title}")
        logp = job.outdir / "job.log"
        ok = True
        with open(logp, "a", encoding="utf-8", errors="replace", buffering=1) as log:
            log.write(f"=== {job.title}\n=== started {now_iso()}\n=== output: {job.outdir}\n\n")
            for step in job.steps:
                if job.cancelled:
                    ok = False
                    break
                if callable(step) and not isinstance(step, Step):
                    try:
                        step(job, log)
                    except Exception as e:
                        log.write(f"\n[error] {e}\n{traceback.format_exc()}\n")
                        ok = False
                        break
                    continue
                rc = self._exec(job, step, log)
                if rc not in step.ok_codes:
                    if step.optional:
                        log.write(f"[warn] step '{step.label or step.argv[0]}' exited with {rc}; continuing\n")
                    else:
                        log.write(f"[error] step '{step.label or step.argv[0]}' exited with {rc}\n")
                        ok = False
                        break
            if ok and not job.cancelled and job.on_done:
                try:
                    job.on_done(job, log)
                except Exception as e:
                    log.write(f"[warn] post-processing failed: {e}\n")
            status = "cancelled" if job.cancelled else ("done" if ok else "failed")
            log.write(f"\n=== {status.upper()} {now_iso()}\n")
        case.update_job(job.id, status=status, ended=now_iso(), result=job.result)
        case.log(f"JOB {status.upper()}", f"#{job.id} {job.title}")
        if status == "done":
            for hook in self.post_hooks:
                try:
                    hook(case, job.id)
                except Exception:
                    with open(logp, "a", encoding="utf-8") as log:
                        log.write("\n[post-processing error]\n" + traceback.format_exc())

    def _exec(self, job: Job, step: Step, log) -> int:
        env = dict(os.environ)
        env.update({"PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1"})
        if step.env:
            env.update(step.env)
        shown = " ".join(_q(a) for a in step.argv)
        log.write(f"\n$ {shown}\n")
        if step.cwd:
            log.write(f"  (in {step.cwd})\n")
        kw = {}
        if IS_WINDOWS:
            kw["creationflags"] = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        else:
            kw["start_new_session"] = True
        out_f = open(step.stdout_file, "wb") if step.stdout_file else None
        try:
            job.proc = subprocess.Popen(
                step.argv, cwd=step.cwd, env=env, stdin=subprocess.DEVNULL,
                stdout=out_f if out_f else subprocess.PIPE,
                stderr=subprocess.PIPE if out_f else subprocess.STDOUT, **kw)
        except FileNotFoundError:
            log.write(f"[error] program not found: {step.argv[0]}\n")
            if out_f:
                out_f.close()
            return 127
        stream = job.proc.stderr if out_f else job.proc.stdout
        try:
            for raw in iter(stream.readline, b""):
                log.write(raw.decode("utf-8", "replace").replace("\r", ""))
        finally:
            rc = job.proc.wait()
            if out_f:
                out_f.close()
        return rc


def _q(a: str) -> str:
    return f'"{a}"' if (" " in a or not a) else a


def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        if IS_WINDOWS:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           creationflags=CREATE_NO_WINDOW, capture_output=True)
        else:
            os.killpg(proc.pid, signal.SIGTERM)
            time.sleep(1)
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


runner = JobRunner()
