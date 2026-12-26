# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please do not open a public issue. Report it privately through
[GitHub's private vulnerability reporting](https://github.com/paperlefthand/hashcheck/security/advisories/new).

Include the version (`hashcheck --version`), your platform, and the steps to
reproduce the problem. Anything that makes hashcheck report `OK`, or exit with
0, for a file that does not match its hash is a vulnerability.

hashcheck accepts MD5 and SHA-1 with a warning, because they are still found
on download pages. That those algorithms are not collision-resistant is known
and not a vulnerability in hashcheck.
