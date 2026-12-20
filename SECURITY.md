# Security policy

The XSIAR build on main has no independent security audit. Test with disposable data. The [threat model](docs/THREAT_MODEL.md) and [internal checks](docs/SELF_REVIEW.md) describe the boundaries.

| Version | Status |
| --- | --- |
| 0.8.1 and main | Current Python line. Native release review remains open. |
| 0.8.0 | Update to 0.8.1 for automatic buffer cleanup. |
| 0.7.0 | Separate existing release with different access rules |
| Earlier formats | Selected migration fixtures only |

Use [private reporting](https://github.com/s-i-a-r-r/xsiar/security/advisories/new) when enabled. If unavailable, request a private contact route from the maintainer without posting sensitive details. Never send real files, passphrases, token values, passkey URLs or private keys. Include versions, the operating system and a minimal example with synthetic inputs. The proposed acknowledgement target is 72 hours and the default coordination period is 90 days. Confirm scheduling with the maintainer. Use GitHub Security Advisories for coordinated publication and record confirmed fixes in the changelog.
