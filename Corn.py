
"""
Corn.py
Corn Project Intelligence & Quality Inspector
Version: 2.0.0

Standalone project inspection tool.
Does not modify or delete project files.
"""

from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import re
import sys


class Corn:

    VERSION = "2.0.0"

    IGNORE_DIRS = {
        ".git",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        ".idea",
        ".vscode",
        "dist",
        "build"
    }

    SENSITIVE_NAMES = {
        ".env",
        ".env.local",
        "credentials.json",
        "service-account.json",
        "id_rsa",
        "id_ed25519",
        "private.key"
    }

    SECRET_PATTERNS = [
        re.compile(r"AIza[0-9A-Za-z\-_]{30,}"),
        re.compile(r"-----BEGIN PRIVATE KEY-----"),
        re.compile(r"ghp_[A-Za-z0-9]{20,}"),
        re.compile(r"sk-[A-Za-z0-9]{20,}")
    ]

    def __init__(self, project_path="."):

        self.root = Path(project_path).resolve()

        self.report = {
            "tool": "Corn",
            "version": self.VERSION,
            "project": str(self.root),
            "scan_time": datetime.now(
                timezone.utc
            ).isoformat(),

            "score": 100,

            "statistics": {
                "files_scanned": 0,
                "folders_scanned": 0,
                "total_size_bytes": 0,
                "extensions": {}
            },

            "security": [],
            "warnings": [],
            "suggestions": [],
            "duplicates": [],
            "invalid_json": [],
            "large_files": [],

            "github": {
                "readme": False,
                "license": False,
                "gitignore": False,
                "github_folder": False
            },

            "summary": {}
        }

    def log(self, message):
        print(f"[Corn] {message}")

    def add_issue(self, category, message, deduction=0):

        self.report[category].append(message)

        self.report["score"] = max(
            0,
            self.report["score"] - deduction
        )

    def get_files(self):

        files = []

        for path in self.root.rglob("*"):

            try:
                relative = path.relative_to(self.root)

                if any(
                    part in self.IGNORE_DIRS
                    for part in relative.parts
                ):
                    continue

                if path.is_symlink():
                    continue

                if path.is_file():
                    files.append(path)

            except OSError:
                continue

        return files

    def file_hash(self, path):

        digest = hashlib.sha256()

        try:
            with path.open("rb") as file:

                for chunk in iter(
                    lambda: file.read(8192),
                    b""
                ):
                    digest.update(chunk)

            return digest.hexdigest()

        except OSError:
            return None

    def scan_duplicates(self, files):

        hashes = defaultdict(list)

        for path in files:

            digest = self.file_hash(path)

            if digest:
                hashes[digest].append(
                    str(path.relative_to(self.root))
                )

        for paths in hashes.values():

            if len(paths) > 1:

                self.report["duplicates"].append(paths)

    def scan_file_sizes(self, files):

        for path in files:

            try:
                size = path.stat().st_size

                self.report["statistics"][
                    "total_size_bytes"
                ] += size

                if size > 10 * 1024 * 1024:

                    self.report["large_files"].append({
                        "file": str(path.relative_to(self.root)),
                        "size_bytes": size
                    })

            except OSError:
                continue

    def scan_security(self, files):

        for path in files:

            name = path.name.lower()
            relative = str(path.relative_to(self.root))

            if name in self.SENSITIVE_NAMES:

                self.add_issue(
                    "security",
                    f"Sensitive filename detected: {relative}",
                    10
                )

            if name.startswith(".env"):

                self.add_issue(
                    "security",
                    f"Environment file detected: {relative}",
                    10
                )

            if path.suffix.lower() not in {
                ".py", ".js", ".ts", ".html",
                ".json", ".txt", ".yml", ".yaml"
            }:
                continue

            try:

                if path.stat().st_size > 1024 * 1024:
                    continue

                content = path.read_text(
                    encoding="utf-8",
                    errors="ignore"
                )

                for pattern in self.SECRET_PATTERNS:

                    if pattern.search(content):

                        self.add_issue(
                            "security",
                            f"Possible exposed secret in: {relative}",
                            15
                        )

                        break

            except OSError:
                continue

    def scan_json(self, files):

        for path in files:

            if path.suffix.lower() != ".json":
                continue

            try:

                with path.open(
                    "r",
                    encoding="utf-8"
                ) as file:

                    json.load(file)

            except (json.JSONDecodeError, UnicodeDecodeError):

                self.report["invalid_json"].append(
                    str(path.relative_to(self.root))
                )

            except OSError:
                continue

    def scan_structure(self, files):

        extensions = Counter()

        for path in files:

            extensions[
                path.suffix.lower() or "no_extension"
            ] += 1

            try:

                if path.stat().st_size == 0:

                    self.add_issue(
                        "warnings",
                        f"Empty file: {path.relative_to(self.root)}",
                        2
                    )

            except OSError:
                continue

        self.report["statistics"]["extensions"] = dict(
            extensions
        )

        self.report["statistics"]["files_scanned"] = len(
            files
        )

        self.report["statistics"]["folders_scanned"] = sum(
            1 for p in self.root.rglob("*")
            if p.is_dir()
            and not any(
                part in self.IGNORE_DIRS
                for part in p.relative_to(self.root).parts
            )
        )

    def scan_github(self):

        checks = {
            "readme": self.root / "README.md",
            "license": self.root / "LICENSE",
            "gitignore": self.root / ".gitignore",
            "github_folder": self.root / ".github"
        }

        for name, path in checks.items():

            self.report["github"][name] = path.exists()

        if not checks["readme"].exists():

            self.report["suggestions"].append(
                "Create README.md to explain your project."
            )

        if not checks["license"].exists():

            self.report["suggestions"].append(
                "Consider adding a LICENSE file."
            )

        if not checks["gitignore"].exists():

            self.report["suggestions"].append(
                "Create .gitignore to exclude unnecessary files."
            )

        if not checks["github_folder"].exists():

            self.report["suggestions"].append(
                "Consider adding .github workflows and templates."
            )

    def generate_summary(self):

        self.report["summary"] = {
            "security_issues": len(
                self.report["security"]
            ),

            "warnings": len(
                self.report["warnings"]
            ),

            "duplicate_groups": len(
                self.report["duplicates"]
            ),

            "invalid_json_files": len(
                self.report["invalid_json"]
            ),

            "large_files": len(
                self.report["large_files"]
            ),

            "suggestions": len(
                self.report["suggestions"]
            )
        }

    def save_report(self):

        output = self.root / "corn-report.json"

        try:

            output.write_text(
                json.dumps(
                    self.report,
                    indent=4,
                    ensure_ascii=False
                ),
                encoding="utf-8"
            )

            self.log("Report saved: corn-report.json")

        except OSError as error:

            self.log(
                f"Could not save report: {error}"
            )

    def display_report(self):

        print("\n")
        print("=" * 48)
        print("              CORN INSPECTOR")
        print("=" * 48)

        print(f"Version: {self.VERSION}")

        print(
            f"Project: {self.root}"
        )

        print(
            f"Files scanned: "
            f"{self.report['statistics']['files_scanned']}"
        )

        print(
            f"Folders scanned: "
            f"{self.report['statistics']['folders_scanned']}"
        )

        print(
            f"Project score: "
            f"{self.report['score']}/100"
        )

        print("\nSECURITY ISSUES")

        for issue in self.report["security"]:
            print(f"  [!] {issue}")

        if not self.report["security"]:
            print("  No obvious secret patterns detected.")

        print("\nWARNINGS")

        for warning in self.report["warnings"]:
            print(f"  [!] {warning}")

        print("\nDUPLICATE FILES")

        for group in self.report["duplicates"]:
            print(f"  {group}")

        print("\nINVALID JSON")

        for file in self.report["invalid_json"]:
            print(f"  [!] {file}")

        print("\nSUGGESTIONS")

        for suggestion in self.report["suggestions"]:
            print(f"  [+] {suggestion}")

        print("\n" + "=" * 48)

    def run(self):

        if not self.root.exists():

            self.log("Project path does not exist.")
            return None

        if not self.root.is_dir():

            self.log("Project path is not a directory.")
            return None

        self.log("Starting inspection...")

        files = self.get_files()

        self.scan_structure(files)
        self.scan_file_sizes(files)
        self.scan_duplicates(files)
        self.scan_security(files)
        self.scan_json(files)
        self.scan_github()

        self.generate_summary()
        self.save_report()
        self.display_report()

        self.log("Inspection completed.")

        return self.report


if __name__ == "__main__":

    target = (
        sys.argv[1]
        if len(sys.argv) > 1
        else "."
    )

    Corn(target).run()