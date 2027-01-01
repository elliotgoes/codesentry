# test_jobs.py
# A big scan is shared by several processes, and must say the same as one process alone.
import multiprocessing
import os
import shutil
import subprocess
import sys
from concurrent.futures.process import BrokenProcessPool, ProcessPoolExecutor

import pytest

from codesentry import repo_fetch, scan_engine
from codesentry.cli_main import main
from codesentry.scan_engine import scan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def project(tmp_path, monkeypatch):
    for i in range(30):
        folder = tmp_path / ("tests" if i % 3 else "src")
        folder.mkdir(exist_ok=True)
        (folder / f"f{i}.py").write_text(f"password = 'Xk9mQ2pLw{i}Zt'\neval(a{i})\neval(b)  # codesentry:ignore reason {i}\n")
    (tmp_path / "big.py").write_text("eval(x)\n" * 40)
    monkeypatch.setattr(scan_engine, "_WORTH_SPLITTING", 100)
    monkeypatch.setattr(scan_engine, "_GROUP", 300)
    return tmp_path


@pytest.fixture
def pools(monkeypatch):
    """The number of processes of each pool that is opened."""
    sizes = []

    class Pool(ProcessPoolExecutor):
        def __init__(self, workers, **options):
            sizes.append(workers)
            super().__init__(workers, **options)
    monkeypatch.setattr("concurrent.futures.ProcessPoolExecutor", Pool)
    return sizes


def _all(folder, **options):
    skipped, ignored = [], []
    found = scan([str(folder)], ["f3*"], max_file_bytes=250, skipped=skipped, ignored=ignored, **options)
    return found, skipped, ignored          # with the fingerprints, which need the same salt everywhere


def test_same_result_in_the_same_order(project, monkeypatch, pools):
    monkeypatch.setattr(scan_engine, "_cpus", lambda: 3)
    found, skipped, ignored = alone = _all(project)
    assert (len(found), len(skipped), len(ignored)) == (58, 1, 29) and pools == []
    assert _all(project, jobs=4) == alone == _all(project, jobs=None) and pools == [4, 3]
    assert all(f.severity == "HIGH" for f in scan([str(project)], min_severity="HIGH", jobs=2))


@pytest.mark.parametrize("error", [OSError(38, "Function not implemented"), ImportError("no _multiprocessing"),
                                   NotImplementedError("no semaphores"), BrokenProcessPool("out of memory")])
@pytest.mark.parametrize("when", ["start", "work"])
def test_when_the_system_does_not_allow_more_processes(project, monkeypatch, error, when):
    class Pool:
        def __init__(self, *args, **kw):
            if when == "start":
                raise error

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def map(self, *args):
            raise error
    alone = _all(project)
    monkeypatch.setattr("concurrent.futures.ProcessPoolExecutor", Pool)
    assert _all(project, jobs=4) == alone


def test_little_code_stays_in_one_process(project, monkeypatch):
    monkeypatch.setattr(scan_engine, "_WORTH_SPLITTING", 8_000_000)
    monkeypatch.setattr("concurrent.futures.ProcessPoolExecutor", None)
    assert len(_all(project, jobs=4)[0]) == 58


def test_groups(tmp_path, monkeypatch):
    monkeypatch.setattr(scan_engine, "_WORTH_SPLITTING", 20)
    monkeypatch.setattr(scan_engine, "_GROUP", 10)
    files = []
    for name, size in (("a", 4), ("b", 6), ("c", 1), ("huge", 100), ("d", 9), ("e", 30), ("f", 1)):
        (tmp_path / name).write_bytes(b"x" * size)
        files.append((str(tmp_path / name), name))
    files.append((str(tmp_path / "gone"), "gone"))
    groups = scan_engine._groups(files, 50)
    assert [[place for _, place in g] for g in groups] == [["a", "b"], ["c", "huge", "d"], ["e"], ["f", "gone"]]
    monkeypatch.setattr(scan_engine, "_WORTH_SPLITTING", 52)
    assert scan_engine._groups(files, 50) == [files]


@pytest.mark.parametrize("method", multiprocessing.get_all_start_methods())
def test_command_line_with_each_way_to_start_a_process(project, method):
    """Linux, macOS and Windows do not start processes in the same way, and a new process has to get the
    salt of the baseline, or every secret looks changed."""
    code = ("import multiprocessing, sys; from codesentry import scan_engine as s; from codesentry.cli_main import main\n"
            f"multiprocessing.set_start_method({method!r}); s._WORTH_SPLITTING = 1; s._GROUP = 2000\n"
            "sys.exit(main(['.', *sys.argv[1:]]))")
    for args in (["-j", "1", "--write-baseline", "accepted"], ["-j", "3", "--baseline", "accepted"]):
        run = subprocess.run([sys.executable, "-c", code, *args], cwd=project, env={**os.environ, "PYTHONPATH": ROOT},
                             capture_output=True, text=True)
        assert (run.returncode, run.stderr) == (0, "") and "Accepted in accepted: 100" in run.stdout


def test_the_option_reaches_folders_and_links(project, pools, monkeypatch):
    monkeypatch.setattr(repo_fetch, "_clone", lambda url, to, ref=None: shutil.copytree(project, to, dirs_exist_ok=True))
    assert main([str(project), "-j", "3"]) == main(["https://github.com/o/r", "-j", "2"]) == 1
    assert pools == [3, 2]


@pytest.mark.parametrize("jobs", ["0", "62", "x"])
def test_number_of_processes_is_checked(tmp_path, jobs):
    with pytest.raises(SystemExit) as exit_:
        main([str(tmp_path), "--jobs", jobs])
    assert exit_.value.code == 2
