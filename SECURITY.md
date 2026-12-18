# Security Policy

## Scope

This repository contains research/reference code for authorized vehicle and
laboratory testing. It is not a production service and does not include
credentials, certificates, private keys, or real device data.

## Reporting

Please do **not** open public issues containing:

- real rootkeys, certificates, private keys, tokens, PINs, phone numbers, VINs,
  device identifiers, location data, or device dumps;
- steps that target third-party vehicles/accounts without authorization;
- bypasses for vendor authentication/security controls.

For a security issue in this repository's code, use GitHub's private
security-advisory feature on the repository (after it is published), or contact
the repository maintainers privately. Redact sensitive data from logs and
reports.

## Safe usage

- Use only on equipment you own or are explicitly authorized to test.
- Run the mock server on an isolated network / lab T-Box; never expose the HTTP
  control API to the public internet without TLS and strong authentication.
- Keep `rootkey.conf`, session keys, API keys, certificates, and tokens out of
  git, screenshots, issues, and chat logs.
- Back up original T-Box configuration and know how to restore it before any
  lab change.
- Vehicle motion/engine/unlock testing must be done only in a safe, controlled
  environment with the owner's permission.

## Supported versions

This is a research snapshot; no formal security support or SLA is provided.
