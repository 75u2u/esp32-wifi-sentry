<!-- SPDX-License-Identifier: MIT -->
# Security Policy

## Scope

WiFi Sentry is a **defensive** monitoring tool that only listens, except for
ordinary Probe Requests sent by an operator-requested active scan. The security
concerns that matter here are:

- memory safety of the frame parser (it consumes hostile input from the air),
- input handling of the serial console (bounded lines, range-checked numbers),
- output encoding of attacker-controlled strings (SSIDs, BLE names),
- the project's core invariant that **the firmware never transmits attack or
  raw frames** (the only transmission is an operator-requested active scan).

## Reporting a vulnerability

Please report security issues **privately** rather than opening a public issue:

1. Use GitHub's **"Report a vulnerability"** (Security → Advisories) on this
   repository, or
2. email the maintainers at the address listed on the repository profile.

Include a description, affected version/commit, and reproduction steps. We aim
to acknowledge within a few days. Please give us reasonable time to publish a
fix before any public disclosure.

## What is explicitly out of scope

- Requests to add a transmit / attack capability (deauth injection, evil-twin
  AP, beacon spam). These are refused on principle; a PR adding one will fail CI.
- Using the tool against networks you do not own or are not authorised to
  assess. That is a misuse question, not a vulnerability in the software.

## Supported versions

This project is pre-1.0. Security fixes are applied to `main`.
