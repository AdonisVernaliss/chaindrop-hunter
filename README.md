# ChainDrop Hunter

A read-only forensic scanner for detecting indicators of compromise associated with the ChainDrop npm supply-chain worm.

## Background

On August 4, 2026, StepSecurity published a technical analysis of a self-propagating npm worm named ChainDrop.

According to the report, the campaign compromised hundreds of npm packages and thousands of package versions within several hours. The malicious packages used npm lifecycle scripts to download the legitimate Bun runtime and execute an obfuscated second-stage payload.

The payload was reported to steal developer and CI/CD credentials, propagate through compromised npm accounts, and establish persistence through developer tooling such as Claude Code, Visual Studio Code, and GitHub Actions.

ChainDrop Hunter was created in response to this incident as a standalone tool for checking local development environments, repositories, installed dependencies, lockfiles, package-manager logs, and persistence artifacts.

Technical reference:

https://www.stepsecurity.io/blog/chaindrop-npm-worm

## Purpose

The scanner is intended for:

- developers;

- security researchers;

- system administrators;

- incident responders;

- CI/CD maintainers.

It performs static analysis only.

The scanner does not execute:

- npm;

- Node.js;

- Bun;

- JavaScript files;

- package lifecycle scripts;

- shell scripts;

- discovered payloads.

It does not remove, quarantine, or modify files.

## Features

ChainDrop Hunter can detect:

- known malicious SHA-256 hashes;

- known compromised package versions;

- affected dependencies in npm lockfiles;

- affected dependencies in pnpm lockfiles;

- affected dependencies in Yarn lockfiles;

- affected dependencies in Bun lockfiles;

- malicious versions installed under `node_modules`;

- suspicious `preinstall`, `install`, `postinstall`, and `prepare` scripts;

- suspicious `setup.mjs` downloaders;

- obfuscated JavaScript payload candidates;

- credential-access and process-execution patterns;

- Ethereum and EtherHiding-related indicators;

- Claude Code persistence;

- Visual Studio Code persistence;

- suspicious GitHub Actions workflows;

- token-monitor persistence;

- macOS LaunchAgent persistence;

- Linux systemd persistence;

- cron-related persistence;

- package-manager logs containing installation evidence;

- temporary Bun staging artifacts.

The scanner supports:

- parallel scanning;

- custom IOC files;

- JSON reports;

- HTML reports;

- CSV reports;

- SARIF reports;

- configurable severity thresholds;

- path exclusions.

## Requirements

- Python 3.10 or newer

- macOS, Linux, or Windows

No third-party Python packages are required.

## Installation

Clone the repository:

```bash

git clone https://github.com/YOUR_USERNAME/chaindrop-hunter.git

cd chaindrop-hunter