# NOTICE

This repository is an independent research/reference project. It is **not**
affiliated with, sponsored by, or endorsed by FAW, Hongqi, or any vehicle,
head-unit, T-Box, or cloud-service vendor. Product names and trademarks belong
to their respective owners.

## Scope of the license

The MIT license in [LICENSE](./LICENSE) applies to original code and
documentation created for this repository. It does **not** grant rights to:

- third-party firmware, APKs, decompiled code, certificates, private keys, or
  other proprietary assets;
- protocol details, constants, certificates, or identifiers that were
  reverse-engineered from third-party products and may be subject to separate
  intellectual-property, contract, or legal restrictions.

No proprietary binaries, APKs, firmware images, vendor certificates, private
keys, real device rootkeys, or user data are included in this repository.

## Reverse engineering / interoperability

The app SDK, head-unit notes, and T-Box TSP notes describe reverse-engineered
interfaces and protocol behavior for research and interoperability testing on
authorized, owned equipment. The authors make no representation that
publication or use of these materials is permitted in every jurisdiction or
under every vendor agreement. Review applicable law, terms, and contracts
before publishing or using them.

## High-risk vehicle control

T-Box cloud replacement and remote vehicle control are **high-risk** and can
affect safety-critical functions (including emergency call, OTA, remote
diagnostics, warranty, and anti-theft services). See
[DISCLAIMER.md](./DISCLAIMER.md) before using any code or method in this
repository.

## Suggested publication split

For public release, consider:

1. a public repository for the app login/control SDK and protocol notes, with
   all credential assets removed; and
2. a private or gated repository/release for the T-Box TSP replacement code
   and deployment method, subject to legal review.

See [docs/open-source-notes.md](./docs/open-source-notes.md) and
[docs/assets-and-credentials.md](./docs/assets-and-credentials.md).
