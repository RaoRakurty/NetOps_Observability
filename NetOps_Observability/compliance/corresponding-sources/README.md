# Retained corresponding source (Correlix-owned copies)

Files here are **Correlix's retained copies** of corresponding source that a GPL/LGPL/AGPL/Sleepycat
component shipped in a Correlix image obliges us to make available (tracker 238, owner decision
2026-09-05: "if Correlix ships the binary, Correlix retains the compliance artifacts"). Each file is
pinned by name, upstream URL, size and sha256 in `scripts/source-mirror.json`; the installer
(`scripts/make-installer.sh`) takes the copy from here FIRST — unasked, with no environment variable
to set — and re-verifies the checksum exactly as it would a fresh download. Upstream URLs are
provenance and a retrieval source, never the compliance evidence.

**2026-09-14:** that used to be true only when the caller exported
`CORRELIX_SOURCE_MIRROR_DIR`, which `release-bundle.yml` does not, so the release bundle fetched all
35 artifacts live and CI run 34789741432 died on `busybox 1.37.0-r12` with
`curl: (22) … error: 418` from gitlab.alpinelinux.org — while the byte-identical retained copy sat
in this directory in the same checkout. The installer now tries, in order:
`$CORRELIX_SOURCE_MIRROR_DIR/<file>`, the pin's `retained_in_git` path, and this directory; a
candidate is used only if it hashes to the pin, a candidate that does NOT match fails the build
(never a fallback to the network), and a stale copy that is stepped over is named on stderr.

**Why retention is not optional.** `base-files` is the proof: the exact versions our images ship
(`12.4+deb12u14`, `13.8+deb13u5`) had already been superseded in Debian's live pool and had to be
recovered from `snapshot.debian.org`. Upstream availability decays; a pinned URL is a retrieval
hint, not an archive.

**What is kept here and what is not.** Archives up to ~500 KB live in git — every Alpine packaging
archive, the small Debian source packages, and four small upstream tarballs. Larger upstream
tarballs belong to the **Correlix corresponding-source archive**: AWS S3 with Versioning and Object
Lock, content-addressed by sha256, in a company-controlled account (owner decision 2026-09-05,
tracker 262 — design in `docs/compliance/SOURCE_ARCHIVE.md`, tooling in
`scripts/source-archive.py`, git-side record in `docs/compliance/source-archive-index.json`).

Ingest is separate from release: an artifact is fetched from its pinned URL, verified, uploaded
under an Object Lock retention stamp and **read back and re-hashed** once; every release afterwards
reads it from the archive and never from upstream, and a missing artifact FAILS the release. Both
locations are Correlix-controlled retention — git history for the small ones, Object Lock for the
large ones — and neither is trusted without its checksum.

**The archive is empty today.** The company AWS account, bucket and roles do not exist yet (tracker
262 is blocked on the owner), so the table at the bottom of this file is still fetched per release
from its pinned URL. That is exactly the gap the archive closes, and it is why nothing was moved
out of this directory.

## Retained here (20 files, 1144 KB total)

**Pruned to what ships (2026-12-10).** After `netops-frontend`/`netops-nginx` moved to
`nginx:1.30-alpine-slim`, fifteen files here described versions no Correlix image carries any more —
the 1.27-era `geoip`, `gettext` 0.22.5, `libgcrypt`, `libgpg-error`, `libidn2`, `libunistring`
packaging, and the Debian `hostname`, `libseccomp`, `netbase` 6.5 and `base-files` 13.8 sources left
over from `netops-correlation`'s pre-Alpine base (tracker 263). They were deleted with their pins;
`git show` recovers them if a past release has to be re-audited. Every file below is either carried
by a shipped image (checked against `docs/compliance/oci-inventory.json`) or marked **fixture**:
the Alpine 3.21 versions the inherited-layer regression image (`tests/fixtures/oci-regression/`,
scanned against this same pin table by `tests/test_oci_compliance.py` and `supply-chain.yml`)
still contains. A fixture row goes when that fixture is regenerated, never on its own.

| file | what it is | size | licence |
|---|---|---|---|
| `alpine-baselayout-3.6.8-r1-alpine-aports.tar.gz` | Alpine packaging of alpine-baselayout 3.6.8-r1 at aports commit 5f0cd78 — APKBUILD + patches + build config (**fixture** — oci-regression only) | 7 KB | GPL-2.0-only |
| `alpine-baselayout-3.7.2-r1-alpine-aports.tar.gz` | Alpine packaging of alpine-baselayout 3.7.2-r1 at aports commit 60a7585 — APKBUILD + patches + build config (also netops-correlation) | 11 KB | GPL-2.0-only |
| `apk-tools-2.14.6-r3-alpine-aports.tar.gz` | Alpine packaging of apk-tools 2.14.6-r3 at aports commit 41847d6 — APKBUILD + patches + build config (**fixture** — oci-regression only) | 6 KB | GPL-2.0-only |
| `apk-tools-3.0.9-r0-alpine-aports.tar.gz` | Alpine packaging of apk-tools 3.0.9-r0 at aports commit 13685e8 — APKBUILD + patches + build config | 3 KB | GPL-2.0-only |
| `apk-tools-v2.14.6.tar.gz` | upstream release of apk-tools 2.14.6 (**fixture** — oci-regression only) | 194 KB | GPL-2.0-only |
| `apk-tools-v3.0.9.tar.gz` | upstream release of apk-tools 3.0.9 | 383 KB | GPL-2.0-only |
| `base-files_12.4+deb12u14.dsc` | Debian source-package manifest for base-files 12.4+deb12u14 (bookworm) — the OpenPGP-signed .dsc that names and checksums the tarball | 1 KB | GPL-2.0-or-later |
| `base-files_12.4+deb12u14.tar.xz` | complete Debian source package for base-files 12.4+deb12u14 (native package) | 64 KB | GPL-2.0-or-later |
| `busybox-1.37.0-r12-alpine-aports.tar.gz` | Alpine packaging of busybox 1.37.0-r12 at aports commit 9c49608 — APKBUILD + patches + build config (**fixture** — oci-regression only) | 67 KB | GPL-2.0-only — the packaging is distributed under the package's own licence |
| `busybox-1.37.0-r31-alpine-aports.tar.gz` | Alpine packaging of busybox 1.37.0-r31 at aports commit c3ef5d1 — APKBUILD + patches + build config | 74 KB | GPL-2.0-only — the packaging is distributed under the package's own licence |
| `gettext-1.0-r0-alpine-aports.tar.gz` | Alpine packaging of gettext 1.0-r0 at aports commit a0b12db — APKBUILD + patches + build config (also netops-correlation) | 4 KB | GPL-3.0-or-later AND LGPL-2.1-or-later AND MIT |
| `musl-1.2.5-r9-alpine-aports.tar.gz` | Alpine packaging of musl 1.2.5-r9 at aports commit efd4d5d — APKBUILD + patches + build config (**fixture** — oci-regression only) | 15 KB | MIT AND BSD-2-Clause AND GPL-2.0-or-later |
| `musl-1.2.6-r2-alpine-aports.tar.gz` | Alpine packaging of musl 1.2.6-r2 at aports commit f5640d3 — APKBUILD + patches + build config (netops-correlation) | 17 KB | MIT AND BSD-2-Clause AND GPL-2.0-or-later |
| `musl-1.2.6-r3-alpine-aports.tar.gz` | Alpine packaging of musl 1.2.6-r3 at aports commit 8f79d39 — APKBUILD + patches + build config | 19 KB | MIT AND BSD-2-Clause AND GPL-2.0-or-later |
| `netbase_6.4.dsc` | Debian source-package manifest for netbase 6.4 (bookworm) — the OpenPGP-signed .dsc that names and checksums the tarball | 1 KB | GPL-2.0-only |
| `netbase_6.4.tar.xz` | complete Debian source package for netbase 6.4 (native package) | 31 KB | GPL-2.0-only |
| `pax-utils-1.3.8-r1-alpine-aports.tar.gz` | Alpine packaging of pax-utils 1.3.8-r1 at aports commit 398a5ae — APKBUILD + patches + build config (**fixture** — oci-regression only) | 1 KB | GPL-2.0-only |
| `pax-utils-1.3.8.tar.xz` | upstream release of pax-utils 1.3.8 (**fixture** — oci-regression only) | 120 KB | GPL-2.0-only |
| `pax-utils-1.3.9-r1-alpine-aports.tar.gz` | Alpine packaging of pax-utils 1.3.9-r1 at aports commit c61801e — APKBUILD + patches + build config (also netops-correlation) | 1 KB | GPL-2.0-only |
| `pax-utils-1.3.9.tar.xz` | upstream release of pax-utils 1.3.9 | 121 KB | GPL-2.0-only |

## Pinned but NOT retained here — for the Correlix S3 archive (tracker 262)

Until that archive exists these are fetched per release from the URL in `scripts/source-mirror.json`
and checksum-verified. Once it does, `scripts/source-archive.py ingest --all` puts them there and
the release reads them from it instead.

**Retention re-examined 2026-09-07 (busybox and musl), answer: still NO.** `busybox.net` stopped
answering — 20 s connect timeout from the lab and from GitHub-hosted runners — and took the blocking
`supply-chain` workflow red with it, which is a good argument for retaining the tarball here and a
bad reason to ignore the rule that says where it goes. `scripts/source-retention-policy.json`
(`scope.git_retention_threshold_bytes`) puts the git/S3 cut line at **524 288 bytes**:
`busybox-1.37.0.tar.bz2` is 2 565 764 bytes (4.9×) and `musl-1.2.5.tar.gz` is 1 080 786 bytes (2.1×).
Both belong to the S3 archive, and the threshold is an owner-owned field in a policy file — moving a
cut line to make one CI failure go away is exactly the kind of quiet re-decision that file exists to
prevent. So neither was committed here.

What was done instead: `scripts/source-mirror.json` lists **alternate mirrors** for every artifact not retained here — `tests/test_source_archive.py::test_every_unretained_artifact_has_an_alternate_mirror` fails if one is missing (until 2026-10-24 only busybox and musl had one, and an ftp.gnu.org outage turned the OCI gate red)
(Alpine's own `distfiles.alpinelinux.org` — the tarball Alpine actually builds the apk from, verified
2026-09-07 to hash to the existing pin byte-for-byte), and
`scripts/source-archive.py materialise` tries **retained copy → mirror directory → pinned URL →
alternate mirrors**, with retries, before anything is placed. CI runs that first and hands the result
to the installer, so a component retained here never touches the network and a component that is not
retained has more than one host to ask. The sha256 gate is unchanged on every path. When the S3
archive exists, `ingest --all` makes step 3 unnecessary for these five artifacts entirely
(`musl-1.2.5.tar.gz` is the oci-regression fixture's; the other four are shipped).

| file | size |
|---|---|
| `busybox-1.37.0.tar.bz2` | 2.6 MB |
| `gettext-1.0.tar.xz` | 10.7 MB |
| `musl-1.2.5.tar.gz` | 1.1 MB |
| `musl-1.2.6.tar.gz` | 1.1 MB |
| `syslog-ng-4.7.1.tar.gz` | 6.9 MB |
