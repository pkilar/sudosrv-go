# Packaging

Everything this project ships as a native package lives here, so "what does
sudosrv install?" has one answer rather than three.

```
VERSION                          one line, no leading "v" -- the only place the version is written
packaging/
├── config/sudosrv.yaml          ┐
├── logrotate/sudosrv.logrotate  │
├── systemd/sudosrv.service      │ SHARED: one copy, installed by every format
├── systemd/logsh-deliver.*      │
├── sysusers/sudosrv.conf        │ that needs it
├── tmpfiles/sudosrv.conf        │
├── man/{sudosrv,logsh}.8        │
├── logsh/logsh-install.sh       ┘
├── stage-source.sh              shared source-snapshot staging
├── rpm/    sudosrv.spec       + build-rpm.sh
├── debian/ control rules ...  + build-deb.sh
└── arch/   PKGBUILD          + build-arch.sh
```

## Building

```sh
make rpm     # or ./packaging/rpm/build-rpm.sh
make deb     # or ./packaging/debian/build-deb.sh
make arch    # or ./packaging/arch/build-arch.sh   (not as root; makepkg refuses)
```

Each script resolves the project root independently of your working directory,
reads `VERSION`, stages a snapshot into a gitignored build tree
(`rpmbuild/`, `debbuild/`, `archbuild/`), injects the version into that format's
field **in the staged copy**, and runs the native builder. The committed
`pkgver` and `Version:` are deliberately implausible placeholders so a package
built by calling the native tool directly cannot be mistaken for a release.

Building needs network access: the module requires Go 1.27, which neither
Debian trixie nor Fedora 43 ships, so each recipe sets `GOTOOLCHAIN=auto` and
lets the distribution toolchain fetch the one it needs. A sealed builder
(`mock` without `--enable-network`, koji) must vendor a toolchain instead.

The RPM script builds for the host architecture only. It used to loop over
x86_64 and aarch64 passing `--target`, but `%build` runs `make build` with no
`GOARCH`, so the "aarch64" package contained an x86_64 binary under an aarch64
tag. Build on the target architecture.

## The shared tier

Anything used by more than one format has exactly one copy, and each recipe
installs *that* path. This is not tidiness: the per-format copies it replaces
had already drifted. The Arch and RPM default configs differed, the Arch unit
had lost its trailing newline, Debian shipped no logrotate config at all, and
Debian installed an untracked `config.yaml` from the repo root — so the package
failed to build from a clean checkout and, on a maintainer's machine, shipped
that machine's local settings to every user.

`TestEveryFormatInstallsTheSharedAssets` and `TestNoSharedAssetIsOrphaned` in
`internal/logshell/packaging_test.go` enforce it: adding a file here without
recording which formats install it fails the suite.

## What legitimately differs

| Concern | RPM | Debian | Arch |
|---|---|---|---|
| logsh binary | `/usr/sbin` | `/usr/sbin` | **`/usr/bin`** — usr-merged, `/usr/sbin` is owned by `filesystem` |
| logsh helper dir | `/usr/libexec/logsh` | `/usr/libexec/logsh` | `/usr/lib/logsh` |
| Service account | `sysusers.d` via `%sysusers_create_compat` | `sysusers.d` via `dh_installsysusers` | `sysusers.d` via a pacman hook |
| State directories | `%attr` in `%files`, plus `tmpfiles.d` | `tmpfiles.d` | `tmpfiles.d` |
| `/bin/kill` for `ExecReload` | `util-linux` | `procps` | `procps-ng` |
| Delivery timer | preset decides | enabled and started | not enabled |

All three create the account from the same `sysusers.d` file; the `-` shell
field lets systemd substitute each distribution's own nologin path, which is at
`/usr/sbin/nologin` on Debian and `/usr/bin/nologin` on Arch. The RPM must ship
that file for a second reason: rpm generates `Requires: user(sudosrv)` from the
`%attr` entries in `%files`, and without a `sysusers.d` file nothing provides
it, so dnf refuses the transaction outright. The hand-written `groupadd`/
`useradd` this replaces created the same account but generated no such Provides.

Each format needs its own opt-in to get there, and none of them is the default:
the RPM needs `%{?sysusers_requires_compat}` and `%sysusers_create_compat`
(`%tmpfiles_create_compat` does not exist -- `%tmpfiles_create` is the macro),
Debian needs `dh $@ --with installsysusers` because `dh_installsysusers` only
joins the default sequence at compat 14, and its input file must exist before
`dpkg-buildpackage` starts, since `dh` decides which commands to skip before
`debian/rules` ever runs.

## The service sandbox

`systemd/sudosrv.service` runs the daemon with no capabilities, a read-only file
system apart from `/var/log/sudosrv` and `/var/spool/sudosrv-cache`, only IPv4,
IPv6 and UNIX sockets, and a system call filter. Settings that need more go in a
drop-in (`systemctl edit sudosrv.service`), never in the shipped unit:

| Configuration | Drop-in lines under `[Service]` |
|---|---|
| Listen on a port below 1024 | `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` and `AmbientCapabilities=CAP_NET_BIND_SERVICE` |
| Write logs, the relay cache or the event logfile elsewhere | `ReadWritePaths=/that/directory` |
| A zoned link-local address (`fe80::1%eth0`) | `RestrictAddressFamilies=AF_NETLINK` |

Upgrading from a unit that granted `CAP_NET_BIND_SERVICE`: a configuration that
listens below 1024 fails to bind until the first drop-in above is added. The
default ports are unaffected.

The unit sets `UMask=0027`: nothing the daemon creates is open to "other", and a
group-readable `iolog_mode` such as `0640` still takes effect.

## Spool delivery (logsh)

`systemd/logsh-deliver.service` and `.timer` send the journals that logsh
sessions left in `server.journal_directory`. The service is the one unit that
differs by format, and only in two paths: each recipe replaces `@SBINDIR@` and
`@LIBEXECDIR@` in its `Exec` lines. The timer is installed verbatim.

| Format | Timer after installation |
|---|---|
| Debian | enabled and started (`dh_installsystemd`) |
| RPM | as the systemd presets say, so not enabled on a stock host |
| Arch | not enabled; the install message says how |

`ExecCondition=` asks `logsh-install.sh spool-configured` first, so a host
with no journal directory skips the run instead of failing it. No maintainer
script starts or stops the service: stopping one in the middle of a delivery
leaves a journal that a person has to reconcile with the server.

The service runs as root, because journals are `0600` and belong to the
accounts they record, with `CAP_DAC_READ_SEARCH` and `CAP_FOWNER` only and
`/var/spool/logsh` as its one writable directory. A spool elsewhere needs a
drop-in (`systemctl edit logsh-deliver.service`) with
`ReadWritePaths=/that/directory`, and must not be under `/tmp`, `/var/tmp` or
`/home`.

## File modes

`/etc/sudosrv/config.yaml` is installed `0640 root:sudosrv`, because it may hold
`api.auth_token`, and logrotate creates the event log `0640 sudosrv:sudosrv`.

The group cannot be recorded in a `.deb` or an Arch package, where the account
does not exist at build time, so `debian/sudosrv.postinst` and
`arch/sudosrv.install` set it; the RPM records it in `%attr`. An upgrade does
not change the owner or mode of a configuration file the administrator edited; a
world-readable one gets a message naming the command.

## Verification

Recipes that parse prove nothing. The standard is that a package manager has
installed the built package, and then upgraded it, in a clean container — see
the verification section of `docs/logsh-deployment.md`.
