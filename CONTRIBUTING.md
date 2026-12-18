# Contributing

Contributions are welcome if they keep the project safe, lawful, and useful for
authorized research.

## Rules

1. **No secrets or private assets.** Do not add certificates, private keys,
   P12/PFX/BKS files, `rootkey.conf`, tokens, PINs, phone numbers, VINs, IMEI,
   location data, APKs, firmware, or decompiled vendor binaries.
2. **Use synthetic test data.** Use values like `TESTVIN0000000001` and a
   freshly generated/self-owned test rootkey.
3. **Authorized use only.** Do not contribute exploits or workflows aimed at
   third-party vehicles/accounts or bypassing vendor security.
4. **Keep scope clear.** Mark code as lab/reference; do not claim production
   readiness or official support.
5. **Tests/docs.** Run `go test ./...` in `tbox/server`, the legacy JS self-test,
   and update relevant docs/verification notes.
6. **Sign-off.** By contributing you confirm you have the right to submit the
   material and agree it is licensed under the repository license (see
   `NOTICE.md` for reverse-engineered/third-party caveats).

## Good first contributions

- Protocol documentation corrections with sanitized evidence.
- Tests for existing protocol codecs/state machines.
- Mock server hardening (rate limits, structured state, graceful reconnect).
- Web UI/CLI usability and accessibility improvements.
- Documentation for safe lab setup, rollback, and verification limits.
