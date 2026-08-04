#!/usr/bin/env python3
"""
ChainDrop Hunter
================

A read-only, dependency-free incident-response scanner for ChainDrop-style npm
supply-chain compromises on macOS, Linux, and Windows.

The scanner does not execute package-manager commands, JavaScript, lifecycle
scripts, Bun, Node.js, shell scripts, or files discovered during scanning.

Detection layers
----------------
1. Exact SHA-256 indicators.
2. Known malicious package/version pairs.
3. npm, pnpm, Yarn, and Bun lockfile exposure.
4. Installed package inspection under node_modules.
5. Lifecycle-script analysis.
6. Suspicious JavaScript payload heuristics.
7. Claude Code, VS Code, GitHub Actions, LaunchAgent, systemd, cron, and shell
   persistence indicators.
8. Temporary files, Bun staging artifacts, and token-monitor indicators.
9. Optional npm-cache and package-manager log inspection.
10. Optional user-supplied IOC feed.
11. JSON, HTML, CSV, and SARIF reporting.

Exit codes
----------
0: No high-confidence compromise indicators.
1: One or more HIGH or CRITICAL findings.
2: Scanner failure or invalid arguments.

This tool is intended for triage. A clean scan is not forensic proof that a
machine was never compromised.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import hashlib
import html
import json
import math
import os
import platform
import re
import stat
import sys
import tempfile
import threading
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

VERSION = "2.0.0"
MAX_TEXT_FILE = 8 * 1024 * 1024
MAX_LOCKFILE = 256 * 1024 * 1024
HASH_CHUNK = 1024 * 1024

SEVERITY_SCORE = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

# Publicly reported exact payload hashes from the initial ChainDrop reporting.
BUILTIN_HASH_IOCS: dict[str, str] = {
    "54dc7ea54a1317cca0e890a2770630cf7fa6c97813e0cb9d2caa93012b350668":
        "Known ChainDrop setup.mjs payload",
    "fd3ca4007b225fdf8de7af4345a19179d5efa8c4bb9205f88cda806e5684b1eb":
        "Known ChainDrop setup.mjs payload from a later propagation wave",
    "9fc2570b7cef51c1b8df116d144d11ff4096357be7d2c4c6367cfc2509cf1bcc":
        "Known ChainDrop second-stage JavaScript payload",
}

# High-confidence package/version pairs from the initial published carrier set.
# The list can be extended with --ioc-file without changing the scanner.
BUILTIN_PACKAGE_IOCS: set[tuple[str, str]] = {
    ("keyv", "6.0.0"),
    ("flat-cache", "6.1.24"),
    ("file-entry-cache", "11.1.6"),
    ("cacheable-request", "13.0.20"),
    ("cache-manager", "7.2.10"),
    ("cacheable", "2.5.1"),
    ("@cacheable/utils", "2.5.1"),
    ("@cacheable/memory", "2.2.1"),
    ("@cacheable/node-cache", "3.1.2"),
    ("@cacheable/net", "2.1.1"),
    ("ecto", "5.0.1"),
}

BUILTIN_DOMAIN_IOCS: set[str] = {
    "npm-cache.com",
    "thebeautifulmarchoftime",
}

BUILTIN_STRING_IOCS: set[str] = {
    "0xE1f2395ee43e45A1556EC6438a88c31B83493103",
    "IfYouBlockThisAPIKeyItWillCrashTheLiveProductionServersOfAllThirdPartyClients",
}

PAYLOAD_FILENAMES = {
    "Math_Symbol.js",
    "math_init.js",
    "router_runtime.js",
}

LOCKFILE_NAMES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
}

PACKAGE_MANAGER_LOG_NAMES = {
    "npm-debug.log",
    "yarn-error.log",
    "pnpm-debug.log",
}

PERSISTENCE_NAMES = {
    "gh-token-monitor.sh",
    "gh-token-monitor.service",
    "com.user.gh-token-monitor.plist",
}

ALWAYS_INTERESTING_NAMES = (
    PAYLOAD_FILENAMES
    | LOCKFILE_NAMES
    | PACKAGE_MANAGER_LOG_NAMES
    | PERSISTENCE_NAMES
    | {
        "setup.mjs",
        "package.json",
        "settings.json",
        "tasks.json",
        "extensions.json",
        "launch.json",
        "crontab",
    }
)

TEXT_EXTENSIONS = {
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".conf",
    ".sh", ".bash", ".zsh", ".fish", ".ps1", ".cmd", ".bat",
    ".service", ".plist", ".log", ".txt",
}

DEFAULT_EXCLUDED_COMPONENTS = {
    ".git",
    ".svn",
    ".hg",
    ".Trash",
    "__pycache__",
}

DEFAULT_EXCLUDED_RELATIVE_PATHS = {
    "Library/Caches",
    "Library/Containers",
    "Library/Group Containers",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Chromium",
    "Library/Application Support/Code/Cache",
    "Library/Application Support/Code/CachedData",
    ".cache/pip",
    ".npm/_cacache",
    ".pnpm-store",
}

SUSPICIOUS_INSTALL_TOKENS = {
    "curl",
    "wget",
    "invoke-webrequest",
    "powershell",
    "pwsh",
    "certutil",
    "bitsadmin",
    "chmod +x",
    "base64 -d",
    "base64 --decode",
    "eval(",
    "child_process",
    "process.env",
    "/tmp/",
    "%temp%",
    "bun.sh",
    "oven-sh/bun",
}

CREDENTIAL_PATH_TOKENS = {
    ".ssh",
    ".aws",
    ".azure",
    ".config/gcloud",
    ".kube",
    ".npmrc",
    ".git-credentials",
    ".docker/config.json",
    ".terraform.d",
    ".vault-token",
    "id_rsa",
    "id_ed25519",
}

NETWORK_AND_EXECUTION_PATTERNS = {
    "download": re.compile(
        rb"(?:https?://|fetch\s*\(|axios\.|https?\.request|XMLHttpRequest|curl\s|wget\s)",
        re.I,
    ),
    "execution": re.compile(
        rb"(?:child_process|execSync|spawnSync|execFile|new\s+Function|eval\s*\()",
        re.I,
    ),
    "credentials": re.compile(
        rb"(?:process\.env|\.npmrc|id_rsa|id_ed25519|\.aws|\.kube|git-credentials|"
        rb"ACTIONS_RUNTIME_TOKEN|NODE_AUTH_TOKEN|NPM_TOKEN|GITHUB_TOKEN)",
        re.I,
    ),
    "obfuscation": re.compile(
        rb"(?:fromCharCode|charCodeAt|atob\s*\(|Buffer\.from\s*\([^,\n]+,\s*['\"]base64|"
        rb"String\.raw|unescape\s*\()",
        re.I,
    ),
    "blockchain": re.compile(
        rb"(?:ethereum|ethers\.|web3|eth_call|jsonrpc|sepolia|mainnet|contractAddress)",
        re.I,
    ),
}

KNOWN_BENIGN_MATH_SYMBOL_PATH = (
    "regenerate-unicode-properties",
    "General_Category",
    "Math_Symbol.js",
)


@dataclass(frozen=True)
class Finding:
    severity: str
    rule_id: str
    category: str
    path: str
    title: str
    evidence: str
    confidence: str
    sha256: str | None = None
    package: str | None = None
    version: str | None = None
    remediation: str | None = None


@dataclass
class ScanStats:
    roots: list[str] = field(default_factory=list)
    directories_visited: int = 0
    candidate_files: int = 0
    files_scanned: int = 0
    files_hashed: int = 0
    bytes_read: int = 0
    permission_errors: int = 0
    parse_errors: int = 0
    skipped_files: int = 0
    started_at_epoch: int = field(default_factory=lambda: int(time.time()))
    elapsed_seconds: float = 0.0


@dataclass
class IOCSet:
    hashes: dict[str, str] = field(default_factory=lambda: dict(BUILTIN_HASH_IOCS))
    packages: set[tuple[str, str]] = field(default_factory=lambda: set(BUILTIN_PACKAGE_IOCS))
    domains: set[str] = field(default_factory=lambda: set(BUILTIN_DOMAIN_IOCS))
    strings: set[str] = field(default_factory=lambda: set(BUILTIN_STRING_IOCS))


class AtomicStats:
    def __init__(self, stats: ScanStats) -> None:
        self.stats = stats
        self.lock = threading.Lock()

    def add(self, field_name: str, amount: int = 1) -> None:
        with self.lock:
            setattr(self.stats, field_name, getattr(self.stats, field_name) + amount)


def stderr(*values: object) -> None:
    print(*values, file=sys.stderr)


def normalize_path(path: Path) -> str:
    return str(path).replace("\\", "/")


def is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def load_ioc_file(path: Path, iocs: IOCSet) -> None:
    """
    Expected JSON structure:

    {
      "hashes": {"sha256": "description"},
      "packages": [{"name": "package", "version": "1.2.3"}],
      "domains": ["example.invalid"],
      "strings": ["unique marker"]
    }
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("The IOC file root must be a JSON object.")

    hashes = data.get("hashes", {})
    if isinstance(hashes, dict):
        for digest, description in hashes.items():
            digest = str(digest).lower().strip()
            if re.fullmatch(r"[0-9a-f]{64}", digest):
                iocs.hashes[digest] = str(description)

    packages = data.get("packages", [])
    if isinstance(packages, list):
        for entry in packages:
            if isinstance(entry, dict):
                name = entry.get("name")
                version = entry.get("version")
                if isinstance(name, str) and isinstance(version, str):
                    iocs.packages.add((name.strip(), version.strip()))

    domains = data.get("domains", [])
    if isinstance(domains, list):
        iocs.domains.update(str(item).lower().strip() for item in domains if str(item).strip())

    strings = data.get("strings", [])
    if isinstance(strings, list):
        iocs.strings.update(str(item) for item in strings if str(item))


def build_excluded_paths(root: Path, include_caches: bool) -> tuple[Path, ...]:
    if include_caches:
        return ()
    return tuple(
        (root / relative).resolve(strict=False)
        for relative in DEFAULT_EXCLUDED_RELATIVE_PATHS
    )


def should_exclude_directory(
    path: Path,
    excluded_paths: tuple[Path, ...],
    extra_excludes: Sequence[Path],
) -> bool:
    if path.name in DEFAULT_EXCLUDED_COMPONENTS:
        return True

    resolved = path.resolve(strict=False)
    for excluded in excluded_paths:
        if resolved == excluded or is_relative_to(resolved, excluded):
            return True

    for excluded in extra_excludes:
        excluded_resolved = excluded.resolve(strict=False)
        if resolved == excluded_resolved or is_relative_to(resolved, excluded_resolved):
            return True

    return False


def is_github_workflow(path: Path) -> bool:
    normalized = normalize_path(path)
    return "/.github/workflows/" in normalized and path.suffix.lower() in {".yml", ".yaml"}


def is_ide_or_agent_file(path: Path) -> bool:
    normalized = normalize_path(path)
    return "/.claude/" in normalized or "/.vscode/" in normalized


def is_persistence_location(path: Path) -> bool:
    normalized = normalize_path(path).lower()
    return any(
        token in normalized
        for token in (
            "/library/launchagents/",
            "/library/launchdaemons/",
            "/.config/systemd/user/",
            "/etc/systemd/",
            "/cron.",
            "/crontab",
            "/startup/",
        )
    )


def is_candidate_file(path: Path, deep: bool) -> bool:
    name = path.name
    if name in ALWAYS_INTERESTING_NAMES:
        return True
    if name.startswith("tmp.dpkg_") and name.endswith(".lock"):
        return True
    if name.startswith("bun-dl-"):
        return True
    if is_github_workflow(path) or is_ide_or_agent_file(path) or is_persistence_location(path):
        return True
    if deep and path.suffix.lower() in TEXT_EXTENSIONS:
        normalized = normalize_path(path)
        return (
            "/node_modules/" in normalized
            or "/.github/" in normalized
            or "/.claude/" in normalized
            or "/.vscode/" in normalized
        )
    return False


def walk_candidates(
    roots: Sequence[Path],
    include_caches: bool,
    cross_filesystems: bool,
    extra_excludes: Sequence[Path],
    deep: bool,
    stats: AtomicStats,
    verbose: bool,
) -> Iterator[Path]:
    seen_files: set[tuple[int, int]] = set()

    for raw_root in roots:
        root = raw_root.expanduser().resolve(strict=False)
        try:
            root_stat = root.stat()
        except OSError as exc:
            stderr(f"[ERROR] Cannot access root {root}: {exc}")
            continue

        root_device = root_stat.st_dev
        excluded_paths = build_excluded_paths(root, include_caches)

        def on_error(exc: OSError) -> None:
            stats.add("permission_errors")
            if verbose:
                stderr(f"[SKIP] {exc}")

        for current, directories, filenames in os.walk(
            root,
            topdown=True,
            followlinks=False,
            onerror=on_error,
        ):
            stats.add("directories_visited")
            current_path = Path(current)

            retained_directories: list[str] = []
            for directory_name in directories:
                candidate = current_path / directory_name
                try:
                    candidate_stat = candidate.lstat()
                    if stat.S_ISLNK(candidate_stat.st_mode):
                        continue
                    if should_exclude_directory(candidate, excluded_paths, extra_excludes):
                        continue
                    if not cross_filesystems and candidate_stat.st_dev != root_device:
                        continue
                    retained_directories.append(directory_name)
                except OSError:
                    stats.add("permission_errors")
            directories[:] = retained_directories

            for filename in filenames:
                path = current_path / filename
                if not is_candidate_file(path, deep):
                    continue
                try:
                    file_stat = path.lstat()
                    if not stat.S_ISREG(file_stat.st_mode) or stat.S_ISLNK(file_stat.st_mode):
                        continue
                    identity = (file_stat.st_dev, file_stat.st_ino)
                    if identity in seen_files:
                        continue
                    seen_files.add(identity)
                except OSError:
                    stats.add("permission_errors")
                    continue
                stats.add("candidate_files")
                yield path


def sha256_file(path: Path, stats: AtomicStats) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(HASH_CHUNK):
            digest.update(chunk)
            stats.add("bytes_read", len(chunk))
    stats.add("files_hashed")
    return digest.hexdigest()


def read_prefix(path: Path, stats: AtomicStats, maximum: int = MAX_TEXT_FILE) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(maximum)
    stats.add("bytes_read", len(data))
    return data


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def printable_ratio(data: bytes) -> float:
    if not data:
        return 1.0
    printable = sum(
        1 for byte in data
        if byte in (9, 10, 13) or 32 <= byte <= 126
    )
    return printable / len(data)


def exact_hash_finding(path: Path, digest: str, iocs: IOCSet) -> Finding | None:
    description = iocs.hashes.get(digest.lower())
    if not description:
        return None
    return Finding(
        severity="CRITICAL",
        rule_id="CD1001",
        category="exact-hash",
        path=str(path),
        title="Exact malicious SHA-256 match",
        evidence=description,
        confidence="certain",
        sha256=digest,
        remediation=(
            "Isolate the host. Preserve evidence. Rebuild the environment from a trusted image "
            "and rotate all secrets from a separate clean device."
        ),
    )


def is_known_benign_math_symbol(path: Path) -> bool:
    normalized = normalize_path(path)
    return all(component in normalized for component in KNOWN_BENIGN_MATH_SYMBOL_PATH)


def package_name_from_node_modules_path(path: str) -> str | None:
    normalized = path.replace("\\", "/")
    marker = "node_modules/"
    if marker not in normalized:
        return None
    suffix = normalized.rsplit(marker, 1)[1].strip("/")
    parts = suffix.split("/")
    if not parts:
        return None
    if parts[0].startswith("@") and len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def iter_package_lock_entries(data: Any) -> Iterator[tuple[str, str]]:
    if not isinstance(data, dict):
        return

    packages = data.get("packages")
    if isinstance(packages, dict):
        for package_path, metadata in packages.items():
            if not isinstance(metadata, dict):
                continue
            version = metadata.get("version")
            if not isinstance(version, str):
                continue
            name = metadata.get("name")
            if not isinstance(name, str) and isinstance(package_path, str):
                name = package_name_from_node_modules_path(package_path)
            if isinstance(name, str):
                yield name, version

    def recurse_dependencies(dependencies: Any) -> Iterator[tuple[str, str]]:
        if not isinstance(dependencies, dict):
            return
        for name, metadata in dependencies.items():
            if not isinstance(metadata, dict):
                continue
            version = metadata.get("version")
            if isinstance(version, str):
                yield str(name), version
            yield from recurse_dependencies(metadata.get("dependencies"))

    yield from recurse_dependencies(data.get("dependencies"))


def lockfile_finding(path: Path, name: str, version: str) -> Finding:
    return Finding(
        severity="HIGH",
        rule_id="CD2001",
        category="dependency-exposure",
        path=str(path),
        title="Known malicious package version in lockfile",
        evidence=(
            f"The dependency graph resolves {name}@{version}. "
            "This establishes exposure but does not, by itself, prove lifecycle-script execution."
        ),
        confidence="high",
        package=name,
        version=version,
        remediation=(
            "Do not run package installation in this environment. Identify whether the version "
            "was installed during the incident window, then rebuild and rotate secrets if execution occurred."
        ),
    )


def scan_json_lockfile(path: Path, iocs: IOCSet, stats: AtomicStats) -> list[Finding]:
    findings: list[Finding] = []
    try:
        size = path.stat().st_size
        if size > MAX_LOCKFILE:
            return [
                Finding(
                    "MEDIUM", "CD2901", "scan-limit", str(path),
                    "Lockfile exceeded the parser size limit",
                    f"Size: {size} bytes; limit: {MAX_LOCKFILE} bytes.",
                    "medium",
                )
            ]
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        stats.add("bytes_read", size)
    except (OSError, json.JSONDecodeError) as exc:
        stats.add("parse_errors")
        return [
            Finding(
                "LOW", "CD2902", "parse-error", str(path),
                "Unable to parse JSON lockfile", str(exc), "low"
            )
        ]

    observed: set[tuple[str, str]] = set()
    for pair in iter_package_lock_entries(data):
        if pair in observed:
            continue
        observed.add(pair)
        if pair in iocs.packages:
            findings.append(lockfile_finding(path, pair[0], pair[1]))
    return findings


def scan_text_lockfile(path: Path, iocs: IOCSet, stats: AtomicStats) -> list[Finding]:
    findings: list[Finding] = []
    try:
        size = path.stat().st_size
        if size > MAX_LOCKFILE:
            return [
                Finding(
                    "MEDIUM", "CD2901", "scan-limit", str(path),
                    "Lockfile exceeded the parser size limit",
                    f"Size: {size} bytes; limit: {MAX_LOCKFILE} bytes.",
                    "medium",
                )
            ]
        text = path.read_text(encoding="utf-8", errors="replace")
        stats.add("bytes_read", size)
    except OSError:
        stats.add("permission_errors")
        return findings

    for name, version in sorted(iocs.packages):
        escaped_name = re.escape(name)
        escaped_version = re.escape(version)

        patterns = [
            # Yarn Classic / Berry descriptor followed by a version field.
            rf'(?ms)^\s*["\']?{escaped_name}@[^:\n]+["\']?:\s*$'
            rf'.{{0,900}}?^\s*version\s*[: ]\s*["\']?{escaped_version}["\']?\s*$',

            # pnpm lockfile package keys.
            rf'(?m)^\s*["\']?/?{escaped_name}@{escaped_version}(?:\([^)]*\))?["\']?:\s*$',

            # pnpm importer or snapshot blocks.
            rf'(?ms)^\s*{escaped_name}:\s*$'
            rf'.{{0,500}}?^\s*(?:version|specifier):\s*["\']?{escaped_version}["\']?\s*$',

            # Bun text lockfile.
            rf'(?m)["\']{escaped_name}["\']\s*:\s*\["{escaped_name}@{escaped_version}"',
        ]

        if any(re.search(pattern, text) for pattern in patterns):
            findings.append(lockfile_finding(path, name, version))

    return findings


def scan_lockfile(path: Path, iocs: IOCSet, stats: AtomicStats) -> list[Finding]:
    if path.name in {"package-lock.json", "npm-shrinkwrap.json"}:
        return scan_json_lockfile(path, iocs, stats)
    if path.name == "bun.lockb":
        try:
            digest = sha256_file(path, stats)
        except OSError:
            return []
        return [
            Finding(
                "INFO", "CD2903", "binary-lockfile", str(path),
                "Binary Bun lockfile was not dependency-parsed",
                f"SHA-256: {digest}. Inspect with a trusted Bun version in an isolated environment.",
                "low",
                sha256=digest,
            )
        ]
    return scan_text_lockfile(path, iocs, stats)


def scan_package_json(path: Path, iocs: IOCSet, stats: AtomicStats) -> list[Finding]:
    findings: list[Finding] = []
    try:
        size = path.stat().st_size
        if size > MAX_TEXT_FILE:
            return findings
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        stats.add("bytes_read", size)
    except (OSError, json.JSONDecodeError):
        stats.add("parse_errors")
        return findings

    if not isinstance(data, dict):
        return findings

    name = data.get("name")
    version = data.get("version")
    if isinstance(name, str) and isinstance(version, str) and (name, version) in iocs.packages:
        findings.append(
            Finding(
                "CRITICAL", "CD2002", "installed-malicious-package", str(path),
                "Known malicious package version is installed",
                f"Installed package: {name}@{version}",
                "certain",
                package=name,
                version=version,
                remediation=(
                    "Treat the environment as compromised if lifecycle scripts were enabled. "
                    "Isolate, preserve evidence, rebuild, and rotate accessible secrets."
                ),
            )
        )

    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return findings

    for hook_name in ("preinstall", "install", "postinstall", "prepare"):
        command = scripts.get(hook_name)
        if not isinstance(command, str):
            continue

        command_lower = command.lower()
        score = 0
        matched: list[str] = []

        for token in sorted(SUSPICIOUS_INSTALL_TOKENS):
            if token in command_lower:
                score += 1
                matched.append(token)

        if "setup.mjs" in command_lower:
            score += 3
            matched.append("setup.mjs")
        if any(name.lower() in command_lower for name in PAYLOAD_FILENAMES):
            score += 5
            matched.append("known payload filename")

        if score >= 5:
            severity = "CRITICAL"
            confidence = "high"
        elif score >= 3:
            severity = "HIGH"
            confidence = "high"
        elif score >= 2:
            severity = "MEDIUM"
            confidence = "medium"
        else:
            continue

        findings.append(
            Finding(
                severity, "CD3001", "lifecycle-script", str(path),
                f"Suspicious npm lifecycle script: {hook_name}",
                f"Command: {command!r}; matched indicators: {', '.join(sorted(set(matched)))}",
                confidence,
                package=name if isinstance(name, str) else None,
                version=version if isinstance(version, str) else None,
                remediation=(
                    "Do not execute the package. Compare the release with the upstream source and "
                    "a known-good previous version."
                ),
            )
        )

    return findings


def scan_payload_candidate(
    path: Path,
    content: bytes,
    digest: str,
    iocs: IOCSet,
) -> list[Finding]:
    findings: list[Finding] = []

    exact = exact_hash_finding(path, digest, iocs)
    if exact:
        findings.append(exact)
        return findings

    if path.name == "Math_Symbol.js" and is_known_benign_math_symbol(path):
        return findings

    normalized = normalize_path(path)
    in_node_modules = "/node_modules/" in normalized
    if not in_node_modules and path.name not in PAYLOAD_FILENAMES:
        return findings

    matched_groups: list[str] = []
    for name, pattern in NETWORK_AND_EXECUTION_PATTERNS.items():
        if pattern.search(content):
            matched_groups.append(name)

    lower = content.lower()
    matched_iocs: list[str] = []

    for domain in iocs.domains:
        if domain.encode("utf-8").lower() in lower:
            matched_iocs.append(domain)

    for marker in iocs.strings:
        if marker.encode("utf-8", errors="ignore") in content:
            matched_iocs.append(marker)

    entropy = shannon_entropy(content[: min(len(content), 1024 * 1024)])
    print_ratio = printable_ratio(content[: min(len(content), 1024 * 1024)])
    file_size = 0
    try:
        file_size = path.stat().st_size
    except OSError:
        pass

    if matched_iocs:
        findings.append(
            Finding(
                "CRITICAL", "CD1002", "payload-content", str(path),
                "Payload contains a known ChainDrop network or string IOC",
                f"Matched: {', '.join(matched_iocs)}",
                "certain",
                sha256=digest,
                remediation=(
                    "Isolate the host and preserve the file. Rebuild from a trusted image and "
                    "rotate secrets from a separate clean device."
                ),
            )
        )
        return findings

    heuristic_score = 0
    if path.name in PAYLOAD_FILENAMES:
        heuristic_score += 2
    if in_node_modules:
        heuristic_score += 1
    if "download" in matched_groups and "execution" in matched_groups:
        heuristic_score += 2
    if "credentials" in matched_groups:
        heuristic_score += 2
    if "blockchain" in matched_groups:
        heuristic_score += 2
    if "obfuscation" in matched_groups:
        heuristic_score += 1
    if entropy >= 7.25 and print_ratio >= 0.70:
        heuristic_score += 1
    if 600_000 <= file_size <= 3_500_000:
        heuristic_score += 1

    if heuristic_score >= 7:
        severity = "HIGH"
        confidence = "high"
    elif heuristic_score >= 4:
        severity = "MEDIUM"
        confidence = "medium"
    elif path.name in PAYLOAD_FILENAMES and in_node_modules:
        severity = "LOW"
        confidence = "low"
    else:
        return findings

    findings.append(
        Finding(
            severity, "CD4001", "suspicious-javascript", str(path),
            "Suspicious JavaScript payload candidate",
            (
                f"Score={heuristic_score}; groups={matched_groups or ['none']}; "
                f"size={file_size}; entropy={entropy:.2f}; printable_ratio={print_ratio:.2f}"
            ),
            confidence,
            sha256=digest,
            remediation=(
                "Compare the file with the published package tarball and upstream source. "
                "Do not execute it during analysis."
            ),
        )
    )
    return findings


def scan_setup_dropper(
    path: Path,
    content: bytes,
    digest: str,
    iocs: IOCSet,
) -> list[Finding]:
    exact = exact_hash_finding(path, digest, iocs)
    if exact:
        return [exact]

    lower = content.lower()
    markers = [
        marker.decode("ascii")
        for marker in (b"oven-sh/bun", b"bun.sh", b"bun-v1.3.13", b"bun-dl-")
        if marker in lower
    ]
    normalized = normalize_path(path)

    if markers and (
        "/node_modules/" in normalized
        or "/.claude/" in normalized
        or "/.vscode/" in normalized
    ):
        return [
            Finding(
                "HIGH", "CD3002", "dropper", str(path),
                "Suspicious setup.mjs Bun downloader",
                f"Matched markers: {', '.join(markers)}",
                "high",
                sha256=digest,
                remediation="Preserve the file and investigate the parent package and execution history.",
            )
        ]

    if "/node_modules/" in normalized:
        return [
            Finding(
                "LOW", "CD3901", "setup-file", str(path),
                "setup.mjs exists under node_modules",
                "No exact hash or high-signal ChainDrop marker matched.",
                "low",
                sha256=digest,
            )
        ]

    return []


def scan_persistence_content(
    path: Path,
    content: bytes,
    digest: str | None,
) -> list[Finding]:
    findings: list[Finding] = []
    normalized = normalize_path(path)
    lower = content.lower()
    compact = re.sub(rb"\s+", b"", lower)

    if normalized.endswith("/.claude/settings.json"):
        if b"sessionstart" in compact and (
            b"setup.mjs" in compact
            or b"math_init.js" in compact
            or b"math_symbol.js" in compact
        ):
            findings.append(
                Finding(
                    "CRITICAL", "CD5001", "claude-persistence", str(path),
                    "Claude Code startup persistence",
                    "A SessionStart hook references a ChainDrop-style dropper or payload.",
                    "high",
                    sha256=digest,
                    remediation="Disable the hook only after preserving evidence and isolating the host.",
                )
            )

    if normalized.endswith("/.vscode/tasks.json"):
        if b"folderopen" in compact and (
            b"setup.mjs" in compact
            or b"math_init.js" in compact
            or b"math_symbol.js" in compact
        ):
            findings.append(
                Finding(
                    "CRITICAL", "CD5002", "vscode-persistence", str(path),
                    "VS Code folder-open persistence",
                    "A runOn=folderOpen task references a ChainDrop-style dropper or payload.",
                    "high",
                    sha256=digest,
                    remediation="Do not reopen the project in VS Code before incident-response containment.",
                )
            )

    if is_github_workflow(path):
        if (
            b"runcopilot" in compact
            and b"tojson(secrets)" in compact
            and b"format-results" in compact
        ):
            findings.append(
                Finding(
                    "CRITICAL", "CD5003", "github-actions-persistence", str(path),
                    "GitHub Actions secret-exfiltration workflow",
                    "The workflow matches the reported Run Copilot persistence pattern.",
                    "high",
                    sha256=digest,
                    remediation=(
                        "Disable affected workflows, audit workflow history and artifacts, "
                        "and rotate repository or organization secrets."
                    ),
                )
            )

    persistence_tokens = (
        b"gh-token-monitor",
        b"launchctl",
        b"systemctl --user",
        b"folderopen",
        b"sessionstart",
    )
    if is_persistence_location(path) and any(token in lower for token in persistence_tokens):
        findings.append(
            Finding(
                "HIGH", "CD5004", "os-persistence", str(path),
                "Suspicious operating-system persistence",
                "A persistence location contains ChainDrop-style monitor or startup indicators.",
                "medium",
                sha256=digest,
                remediation="Preserve the persistence file and inspect its target command before removal.",
            )
        )

    return findings


def scan_path_only(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    normalized = normalize_path(path).lower()

    if path.name in PERSISTENCE_NAMES or "gh-token-monitor" in normalized:
        findings.append(
            Finding(
                "CRITICAL", "CD5005", "token-monitor", str(path),
                "Known token-monitor persistence path",
                "The filename or path matches the reported GitHub-token monitor.",
                "high",
                remediation="Isolate the host and preserve the monitor file before removal.",
            )
        )

    if path.name.startswith("tmp.dpkg_") and path.name.endswith(".lock"):
        findings.append(
            Finding(
                "HIGH", "CD6001", "temporary-artifact", str(path),
                "Known worm-state temporary filename",
                "The temporary filename matches a reported ChainDrop-style state artifact.",
                "medium",
                remediation="Preserve metadata and contents for timeline analysis.",
            )
        )

    if path.name.startswith("bun-dl-"):
        findings.append(
            Finding(
                "MEDIUM", "CD6002", "bun-staging", str(path),
                "Bun download staging artifact",
                "This may be legitimate, but it is relevant when correlated with setup.mjs findings.",
                "low",
            )
        )

    return findings


def scan_package_manager_log(
    path: Path,
    content: bytes,
    iocs: IOCSet,
) -> list[Finding]:
    findings: list[Finding] = []
    text = content.decode("utf-8", errors="replace")

    for name, version in sorted(iocs.packages):
        tokens = (
            f"{name}@{version}",
            f"node_modules/{name}",
        )
        if any(token in text for token in tokens):
            findings.append(
                Finding(
                    "HIGH", "CD7001", "execution-evidence", str(path),
                    "Package-manager log references a known malicious version",
                    f"Log matched {name}@{version}. This is stronger evidence of installation activity.",
                    "high",
                    package=name,
                    version=version,
                    remediation="Correlate the log timestamp with shell history, CI history, and file timestamps.",
                )
            )

    if "setup.mjs" in text and any(token in text.lower() for token in ("preinstall", "postinstall", "install")):
        findings.append(
            Finding(
                "HIGH", "CD7002", "execution-evidence", str(path),
                "Package-manager log references setup.mjs lifecycle execution",
                "The log contains setup.mjs together with an installation lifecycle term.",
                "medium",
                remediation="Treat the host as potentially compromised pending timeline confirmation.",
            )
        )

    return findings


def scan_generic_text_iocs(
    path: Path,
    content: bytes,
    iocs: IOCSet,
) -> list[Finding]:
    lower = content.lower()
    matched_domains = [
        domain for domain in sorted(iocs.domains)
        if domain.encode("utf-8").lower() in lower
    ]
    matched_strings = [
        marker for marker in sorted(iocs.strings)
        if marker.encode("utf-8", errors="ignore") in content
    ]

    if not matched_domains and not matched_strings:
        return []

    return [
        Finding(
            "CRITICAL", "CD1003", "known-string-ioc", str(path),
            "Known ChainDrop content indicator",
            f"Domains: {matched_domains or ['none']}; strings: {matched_strings or ['none']}",
            "certain",
            remediation="Preserve the file and isolate the host.",
        )
    ]


def scan_one_file(
    path: Path,
    iocs: IOCSet,
    stats: AtomicStats,
    deep: bool,
) -> list[Finding]:
    findings = scan_path_only(path)

    if path.name in LOCKFILE_NAMES:
        findings.extend(scan_lockfile(path, iocs, stats))
        stats.add("files_scanned")
        return findings

    if path.name == "package.json":
        findings.extend(scan_package_json(path, iocs, stats))
        stats.add("files_scanned")
        return findings

    try:
        file_size = path.stat().st_size
        if file_size > MAX_TEXT_FILE and path.name not in PAYLOAD_FILENAMES and path.name != "setup.mjs":
            stats.add("skipped_files")
            return findings

        content = read_prefix(path, stats)
    except (OSError, PermissionError):
        stats.add("permission_errors")
        return findings

    digest: str | None = None
    should_hash = (
        path.name in PAYLOAD_FILENAMES
        or path.name == "setup.mjs"
        or is_ide_or_agent_file(path)
        or is_github_workflow(path)
        or is_persistence_location(path)
    )

    if should_hash:
        try:
            digest = sha256_file(path, stats)
        except OSError:
            stats.add("permission_errors")

    if digest:
        exact = exact_hash_finding(path, digest, iocs)
        if exact:
            findings.append(exact)

    if path.name == "setup.mjs" and digest:
        findings.extend(scan_setup_dropper(path, content, digest, iocs))

    if path.name in PAYLOAD_FILENAMES and digest:
        findings.extend(scan_payload_candidate(path, content, digest, iocs))

    if path.name in PACKAGE_MANAGER_LOG_NAMES:
        findings.extend(scan_package_manager_log(path, content, iocs))

    findings.extend(scan_persistence_content(path, content, digest))

    if deep and (
        path.suffix.lower() in TEXT_EXTENSIONS
        or is_github_workflow(path)
        or is_ide_or_agent_file(path)
    ):
        findings.extend(scan_generic_text_iocs(path, content, iocs))
        if normalize_path(path).find("/node_modules/") >= 0 and path.suffix.lower() in {".js", ".mjs", ".cjs"}:
            if digest is None:
                try:
                    digest = sha256_file(path, stats)
                except OSError:
                    digest = None
            if digest:
                findings.extend(scan_payload_candidate(path, content, digest, iocs))

    stats.add("files_scanned")
    return findings


def add_explicit_system_candidates(
    include_logs: bool,
    include_caches: bool,
) -> list[Path]:
    home = Path.home()
    paths: list[Path] = [
        home / ".local/bin/gh-token-monitor.sh",
        home / ".config/gh-token-monitor",
        home / ".config/systemd/user/gh-token-monitor.service",
        home / "Library/LaunchAgents/com.user.gh-token-monitor.plist",
    ]

    if include_logs:
        paths.extend([
            home / ".npm/_logs",
            home / ".yarn",
            home / ".local/share/pnpm",
        ])

    if include_caches:
        paths.extend([
            home / ".npm/_cacache",
            home / ".pnpm-store",
        ])

    temp_root = Path(tempfile.gettempdir())
    paths.append(temp_root)

    results: list[Path] = []
    for path in paths:
        try:
            if path.is_file():
                results.append(path)
            elif path.is_dir():
                if path == temp_root:
                    for pattern in ("tmp.dpkg_*.lock", "bun-dl-*"):
                        results.extend(candidate for candidate in path.glob(pattern) if candidate.is_file())
                elif path.name == "_logs":
                    results.extend(candidate for candidate in path.rglob("*") if candidate.is_file())
                elif "gh-token-monitor" in normalize_path(path):
                    results.extend(candidate for candidate in path.rglob("*") if candidate.is_file())
        except OSError:
            continue
    return results


def deduplicate_findings(findings: Iterable[Finding]) -> list[Finding]:
    unique: dict[tuple[str, str, str, str], Finding] = {}
    for finding in findings:
        key = (finding.severity, finding.rule_id, finding.path, finding.evidence)
        unique[key] = finding
    return sorted(
        unique.values(),
        key=lambda item: (
            -SEVERITY_SCORE[item.severity],
            item.path,
            item.rule_id,
        ),
    )


def risk_summary(findings: Sequence[Finding]) -> dict[str, Any]:
    counts = {severity: 0 for severity in SEVERITY_SCORE}
    for finding in findings:
        counts[finding.severity] += 1

    if counts["CRITICAL"]:
        verdict = "COMPROMISE INDICATORS FOUND"
        action = "Isolate the host and begin incident response."
    elif counts["HIGH"]:
        verdict = "HIGH-RISK EXPOSURE FOUND"
        action = "Stop package installation and investigate before using the environment."
    elif counts["MEDIUM"]:
        verdict = "SUSPICIOUS ARTIFACTS FOUND"
        action = "Review medium-confidence findings manually."
    else:
        verdict = "NO HIGH-CONFIDENCE INDICATORS FOUND"
        action = "This result reduces suspicion but does not prove absence of compromise."

    return {
        "counts": counts,
        "verdict": verdict,
        "recommended_action": action,
    }


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    return asdict(finding)


def write_json_report(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")


def write_csv_report(path: Path, findings: Sequence[Finding]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = list(Finding.__dataclass_fields__.keys())
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for finding in findings:
            writer.writerow(asdict(finding))


def write_html_report(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    findings = report["findings"]
    summary = report["summary"]
    stats = report["statistics"]

    rows = []
    for finding in findings:
        rows.append(
            "<tr>"
            f"<td><span class='sev {html.escape(finding['severity'].lower())}'>"
            f"{html.escape(finding['severity'])}</span></td>"
            f"<td>{html.escape(finding['rule_id'])}</td>"
            f"<td>{html.escape(finding['title'])}</td>"
            f"<td><code>{html.escape(finding['path'])}</code></td>"
            f"<td>{html.escape(finding['evidence'])}</td>"
            f"<td>{html.escape(finding['confidence'])}</td>"
            "</tr>"
        )

    html_document = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ChainDrop Hunter Report</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
       margin: 32px; color: #1f2937; background: #f8fafc; }}
h1, h2 {{ color: #111827; }}
.card {{ background: white; border: 1px solid #e5e7eb; border-radius: 10px;
         padding: 18px; margin: 16px 0; }}
table {{ width: 100%; border-collapse: collapse; background: white; }}
th, td {{ text-align: left; vertical-align: top; border-bottom: 1px solid #e5e7eb;
          padding: 10px; }}
code {{ word-break: break-all; }}
.sev {{ font-weight: 700; }}
.critical {{ color: #991b1b; }}
.high {{ color: #b45309; }}
.medium {{ color: #92400e; }}
.low {{ color: #1d4ed8; }}
.info {{ color: #475569; }}
.small {{ color: #64748b; font-size: 0.9rem; }}
</style>
</head>
<body>
<h1>ChainDrop Hunter Report</h1>
<div class="card">
<strong>Verdict:</strong> {html.escape(summary['verdict'])}<br>
<strong>Recommended action:</strong> {html.escape(summary['recommended_action'])}<br>
<strong>Scanner version:</strong> {html.escape(report['scanner_version'])}<br>
<strong>Platform:</strong> {html.escape(report['platform'])}
</div>
<div class="card">
<h2>Summary</h2>
<p>
Critical: {summary['counts']['CRITICAL']} |
High: {summary['counts']['HIGH']} |
Medium: {summary['counts']['MEDIUM']} |
Low: {summary['counts']['LOW']} |
Info: {summary['counts']['INFO']}
</p>
<p class="small">
Files scanned: {stats['files_scanned']} |
Files hashed: {stats['files_hashed']} |
Candidate files: {stats['candidate_files']} |
Directories visited: {stats['directories_visited']} |
Elapsed: {stats['elapsed_seconds']:.2f} seconds
</p>
</div>
<h2>Findings</h2>
<table>
<thead><tr>
<th>Severity</th><th>Rule</th><th>Title</th><th>Path</th><th>Evidence</th><th>Confidence</th>
</tr></thead>
<tbody>
{''.join(rows) if rows else '<tr><td colspan="6">No findings.</td></tr>'}
</tbody>
</table>
<div class="card small">
This report is a triage aid. Absence of findings is not forensic proof that the
host was never compromised. Lockfile exposure does not by itself prove that a
lifecycle script executed.
</div>
</body>
</html>
"""
    path.write_text(html_document, encoding="utf-8")


def write_sarif_report(path: Path, findings: Sequence[Finding]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)

    rule_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    level_map = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "note",
    }

    for finding in findings:
        rule_map.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "name": finding.category,
                "shortDescription": {"text": finding.title},
                "help": {"text": finding.remediation or finding.evidence},
            },
        )
        results.append({
            "ruleId": finding.rule_id,
            "level": level_map[finding.severity],
            "message": {"text": finding.evidence},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": Path(finding.path).as_uri()}
                }
            }],
            "properties": {
                "severity": finding.severity,
                "confidence": finding.confidence,
                "sha256": finding.sha256,
                "package": finding.package,
                "version": finding.version,
            },
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ChainDrop Hunter",
                    "version": VERSION,
                    "rules": list(rule_map.values()),
                }
            },
            "results": results,
        }],
    }
    path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")


def print_finding(finding: Finding) -> None:
    print(f"[{finding.severity:<8}] {finding.rule_id}  {finding.title}")
    print(f"           Path: {finding.path}")
    print(f"           Evidence: {finding.evidence}")
    print(f"           Confidence: {finding.confidence}")
    if finding.package and finding.version:
        print(f"           Package: {finding.package}@{finding.version}")
    if finding.sha256:
        print(f"           SHA-256: {finding.sha256}")
    if finding.remediation:
        print(f"           Action: {finding.remediation}")
    print()


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read-only ChainDrop and npm supply-chain compromise scanner.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "roots",
        nargs="*",
        default=[str(Path.home())],
        help="Directories to scan.",
    )
    parser.add_argument(
        "--deep",
        action="store_true",
        help="Inspect JavaScript and configuration files under sensitive project paths.",
    )
    parser.add_argument(
        "--include-caches",
        action="store_true",
        help="Include npm, pnpm, and operating-system cache directories.",
    )
    parser.add_argument(
        "--include-logs",
        action="store_true",
        help="Inspect package-manager logs for evidence of installation activity.",
    )
    parser.add_argument(
        "--cross-filesystems",
        action="store_true",
        help="Cross mount-point and filesystem boundaries.",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATH",
        help="Exclude a directory. May be specified more than once.",
    )
    parser.add_argument(
        "--ioc-file",
        type=Path,
        help="Load additional hashes, packages, domains, and strings from a JSON file.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=min(24, max(4, (os.cpu_count() or 4) * 2)),
        help="Number of parallel file workers.",
    )
    parser.add_argument("--json", dest="json_report", type=Path, help="Write a JSON report.")
    parser.add_argument("--html", dest="html_report", type=Path, help="Write an HTML report.")
    parser.add_argument("--csv", dest="csv_report", type=Path, help="Write a CSV report.")
    parser.add_argument("--sarif", dest="sarif_report", type=Path, help="Write a SARIF report.")
    parser.add_argument(
        "--fail-on",
        choices=["medium", "high", "critical"],
        default="high",
        help="Minimum severity that produces exit code 1.",
    )
    parser.add_argument("--verbose", action="store_true", help="Print progress and access errors.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser.parse_args()


def main() -> int:
    args = parse_arguments()

    if args.workers < 1:
        stderr("[ERROR] --workers must be at least 1.")
        return 2

    roots = [Path(value).expanduser() for value in args.roots]
    excludes = [Path(value).expanduser() for value in args.exclude]

    iocs = IOCSet()
    if args.ioc_file:
        try:
            load_ioc_file(args.ioc_file.expanduser(), iocs)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            stderr(f"[ERROR] Unable to load IOC file: {exc}")
            return 2

    stats_data = ScanStats(roots=[str(path) for path in roots])
    stats = AtomicStats(stats_data)
    started = time.monotonic()

    print(f"ChainDrop Hunter {VERSION}")
    print("Mode: read-only")
    print("No package code or lifecycle script will be executed.")
    print(f"Roots: {', '.join(str(path) for path in roots)}")
    print(
        f"Options: deep={args.deep}, include_caches={args.include_caches}, "
        f"include_logs={args.include_logs}, workers={args.workers}"
    )
    print()

    candidates = list(
        walk_candidates(
            roots=roots,
            include_caches=args.include_caches,
            cross_filesystems=args.cross_filesystems,
            extra_excludes=excludes,
            deep=args.deep,
            stats=stats,
            verbose=args.verbose,
        )
    )
    candidates.extend(
        add_explicit_system_candidates(
            include_logs=args.include_logs,
            include_caches=args.include_caches,
        )
    )

    deduplicated_paths: dict[str, Path] = {}
    for path in candidates:
        deduplicated_paths[str(path.resolve(strict=False))] = path
    candidates = list(deduplicated_paths.values())
    stats_data.candidate_files = len(candidates)

    findings: list[Finding] = []

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
            future_map = {
                executor.submit(scan_one_file, path, iocs, stats, args.deep): path
                for path in candidates
            }

            for index, future in enumerate(concurrent.futures.as_completed(future_map), 1):
                path = future_map[future]
                try:
                    findings.extend(future.result())
                except Exception as exc:
                    stats.add("parse_errors")
                    if args.verbose:
                        stderr(f"[ERROR] {path}: {exc}")

                if args.verbose and index % 1000 == 0:
                    print(f"Processed {index}/{len(candidates)} candidate files...")

    except KeyboardInterrupt:
        stderr("\n[ERROR] Scan interrupted.")
        return 2

    stats_data.elapsed_seconds = round(time.monotonic() - started, 3)
    findings = deduplicate_findings(findings)
    summary = risk_summary(findings)

    print(f"Verdict: {summary['verdict']}")
    print(summary["recommended_action"])
    print()
    print(
        "Findings: "
        + ", ".join(
            f"{severity}={summary['counts'][severity]}"
            for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        )
    )
    print(
        f"Scanned {stats_data.files_scanned} files "
        f"from {stats_data.candidate_files} candidates in "
        f"{stats_data.elapsed_seconds:.2f} seconds."
    )
    print()

    for finding in findings:
        print_finding(finding)

    report = {
        "scanner": "ChainDrop Hunter",
        "scanner_version": VERSION,
        "generated_at_epoch": int(time.time()),
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "command_line": sys.argv,
        "summary": summary,
        "statistics": asdict(stats_data),
        "ioc_counts": {
            "hashes": len(iocs.hashes),
            "packages": len(iocs.packages),
            "domains": len(iocs.domains),
            "strings": len(iocs.strings),
        },
        "findings": [finding_to_dict(finding) for finding in findings],
        "limitations": [
            "The affected package list may evolve after publication.",
            "Lockfile exposure does not prove lifecycle-script execution.",
            "A clean result is not forensic proof of absence.",
            "Deleted, memory-only, encrypted, or self-erasing artifacts may not be recoverable by this scanner.",
            "Runtime network telemetry and CI provider audit logs are outside the scope of local static scanning.",
        ],
    }

    try:
        if args.json_report:
            write_json_report(args.json_report.expanduser(), report)
            print(f"JSON report: {args.json_report.expanduser()}")
        if args.html_report:
            write_html_report(args.html_report.expanduser(), report)
            print(f"HTML report: {args.html_report.expanduser()}")
        if args.csv_report:
            write_csv_report(args.csv_report.expanduser(), findings)
            print(f"CSV report: {args.csv_report.expanduser()}")
        if args.sarif_report:
            write_sarif_report(args.sarif_report.expanduser(), findings)
            print(f"SARIF report: {args.sarif_report.expanduser()}")
    except OSError as exc:
        stderr(f"[ERROR] Unable to write report: {exc}")
        return 2

    threshold = {
        "medium": SEVERITY_SCORE["MEDIUM"],
        "high": SEVERITY_SCORE["HIGH"],
        "critical": SEVERITY_SCORE["CRITICAL"],
    }[args.fail_on]

    return 1 if any(SEVERITY_SCORE[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
