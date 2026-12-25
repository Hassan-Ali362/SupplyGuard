# Package trust (`sg-packages-v1`)

Each package version in a scan gets one of five levels. The rules are fixed and live in
`services/api/src/supplyguard/intel/packages.py`; no model or LLM is involved.

| Level | Rule |
|---|---|
| Confirmed malicious | A `MAL-` advisory (OpenSSF, through OSV.dev) lists this exact version. |
| Strongly suspicious | 5 or more points, from at least two categories. |
| Potentially suspicious | 2 or more points. |
| No known indicators | Metadata was read and gives fewer than 2 points. This is not proof that a package is safe. |
| Unknown | Metadata could not be read, or the ecosystem publishes too little of it. |

Heuristics can never make a package "confirmed", however many apply, and they do not
affect the risk score.

| Signal | Category | Points |
|---|---|---|
| Name resembles a well-known package: one letter, punctuation or look-alike characters | name | 2; 1 if little is known about the package or it only adds a number; 0 if the package is established itself |
| Install script pipes a download into a shell, contacts a data-collection service, reads credentials, or hides what it does | script | 3 each |
| Install script downloads something | script | 1 |
| First version from a new publisher, less than 30 days old | history | 1; 2 if it also adds an install script |
| Install script is new in this version | history | 1 |
| The package was first published less than 30 days ago | history | 1 |
| This version was removed from the registry | history | 2 |
| Inflated version number such as 99.99.99 | metadata | 2 |
| No description and no repository | metadata | 1 |
| A dependency comes from Git or a URL instead of the registry | dependencies | 1 |

*Established* means 50,000 or more weekly npm downloads. Where downloads are not known, it
means first published over two years ago with at least five releases.

An install script, a deprecation notice, npm's security placeholder and a Python release
without a wheel are shown for information and carry no points.

## Limits

* Only metadata is read. Malicious code inside a package's files is not detected.
* Install scripts usually call a file (`node install.js`); its contents are not seen.
* The lists of well-known names (`intel/popular/`) hold about 750 packages and need
  updating by hand.
* The history of a package is read only if it has an install script, a similar name, an odd
  version number or an outside dependency, so a changed publisher is not noticed otherwise.
* PyPI does not publish who uploaded a version, so publisher changes cover npm only.
* Packages of all other ecosystems are checked for advisories, and Rust ones for similar names.
