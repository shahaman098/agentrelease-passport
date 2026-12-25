"""Check parallel git branches, each on its own and then all merged together.

Coding agents often work side by side on separate branches. Two branches can each be safe
and still open a route once both are merged. Everything happens in a temporary folder:
the working tree, the branches and the repository's own objects are left alone.
"""
import io
import os
import subprocess
import tarfile
import tempfile
from pathlib import Path

from .engine import compute_passport
from .errors import GateError


class _Repo:
    def __init__(self, root, scratch):
        self.root = str(root)
        self.env = dict(os.environ)
        objects = self.git("rev-parse", "--path-format=absolute", "--git-path", "objects")
        (scratch / "objects").mkdir()
        # New merge results go to the temporary folder, not into the repository.
        self.env.update(GIT_OBJECT_DIRECTORY=str(scratch / "objects"), GIT_ALTERNATE_OBJECT_DIRECTORIES=objects)
        for who in ("AUTHOR", "COMMITTER"):
            self.env.update({f"GIT_{who}_NAME": "gate", f"GIT_{who}_EMAIL": "gate@localhost"})

    def run(self, *args, text=True):
        return subprocess.run(["git", "-C", self.root, *args], capture_output=True, text=text, env=self.env)

    def git(self, *args):
        done = self.run(*args)
        if done.returncode:
            raise GateError("git_failed", f"git {args[0]}: {done.stderr.strip() or 'failed'}")
        return done.stdout.strip()

    def export(self, commit, target):
        done = self.run("archive", "--format=tar", commit, text=False)
        if done.returncode:
            raise GateError("git_failed", f"git archive: {done.stderr.decode(errors='replace').strip()}")
        target.mkdir(parents=True)
        with tarfile.open(fileobj=io.BytesIO(done.stdout)) as tar:
            for item in tar.getmembers():
                # Only plain files, so a link in a branch cannot point outside the folder.
                if item.isfile() and not item.name.startswith("/") and ".." not in Path(item.name).parts:
                    out = target / item.name
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(tar.extractfile(item).read())
        return target


def _reason(passport):
    for entry in passport["entries"]:
        for res in entry["reachable_resources"]:
            if res["blocking"]:
                return f"{entry['id']} can reach {res['url']}"
    for finding in passport["review_findings"]:
        return f"{finding['detail']} at {finding['file']}:{finding['line']}"
    return ""


def check_branches(root, base, policy, names=None, path="."):
    """Rows of (name, verdict, reason): one for each branch, then one for all of them merged."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        repo = _Repo(root, tmp)
        base_commit = repo.git("rev-parse", "--verify", f"{base}^{{commit}}")
        names = names or [n for n in repo.git("for-each-ref", "--format=%(refname:short)", "--no-merged", base_commit, "refs/heads").splitlines() if n != base]
        if not names:
            raise GateError("no_branches", f"No branch has work that is not already in {base}")

        def judge(label, old, new):
            place = tmp / f"{len(rows)}"
            before, after = repo.export(old, place / "base") / path, repo.export(new, place / "head") / path
            compare_with = str(before) if (before / "entry_manifest.json").exists() else None
            try:
                passport = compute_passport(compare_with, str(after), policy, run_smoke_tests=False)
                rows.append((label, passport["verdict"], _reason(passport)))
            except GateError as exc:
                rows.append((label, "ERROR", exc.message))

        rows = []
        commits = {name: repo.git("rev-parse", "--verify", f"{name}^{{commit}}") for name in names}
        for name, commit in commits.items():
            judge(name, repo.git("merge-base", base_commit, commit), commit)
        if len(commits) > 1:
            merged = base_commit
            for name, commit in commits.items():
                done = repo.run("merge-tree", "--write-tree", merged, commit)
                if done.returncode == 1:
                    return rows + [("all together", "REVIEW", f"{name} conflicts with the other branches, so merge by hand and check again")]
                if done.returncode:
                    raise GateError("git_failed", "Checking branches together needs git 2.38 or newer")
                merged = repo.git("commit-tree", done.stdout.split()[0], "-p", merged, "-p", commit, "-m", "merged for checking")
            judge("all together", base_commit, merged)
        return rows
