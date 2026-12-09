# SS Checker

Lightweight Windows system scan utility. Collects operating system, storage,
process, network and installed-software information into a single report.

## Usage

powershell -ExecutionPolicy Bypass -File .\SS-Checker.ps1

The scan report is written to:

%PROGRAMDATA%\SS-Tool\scan-report.txt

## What it checks

- OS caption, version, build, architecture, install date and last boot
- Computer system details: hostname, domain, manufacturer and model
- Processor name and core count
- Fixed logical drives with size, free space and filesystem
- Top running processes by CPU usage
- IPv4 interface configuration
- Installed software inventory from the registry

## Requirements

- Windows 7 / Server 2008 R2 or later
- Windows PowerShell 5.1 or later
