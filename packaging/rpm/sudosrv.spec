%define debug_package %{nil}

Name:           sudosrv
# Injected by build-rpm.sh from the top-level VERSION file. The fallback
# keeps a bare `rpmbuild -bs` parsable; it is deliberately an obviously
# wrong number rather than a plausible one, so a package built without the
# script cannot be mistaken for a release.
Version:        %{?rpm_version}%{!?rpm_version:0.0.0}
Release:        1%{?dist}
Summary:        Go-based sudo I/O log server

License:        Apache-2.0
URL:            https://github.com/pkilar/sudosrv-go
Source0:        %{name}-%{version}.tar.gz
# The shared sysusers and tmpfiles files, staged into SOURCES by build-rpm.sh.
# They are separate Sources rather than paths inside the tarball because
# %%sysusers_create_compat embeds the file's CONTENT at build time and needs a
# path that resolves while the spec is being parsed. (The tmpfiles file is a
# Source for symmetry; its scriptlet takes the installed path, not this one.)
Source1:        sudosrv.sysusers
Source2:        sudosrv.tmpfiles

# The module needs Go 1.27, which no current Fedora ships -- F43 has
# 1.25.12. Declaring >= 1.26 made the package unbuildable there rather than
# merely inconvenient. The floor below is the version that understands
# GOTOOLCHAIN, and %%build sets GOTOOLCHAIN=auto so the distro's Go fetches
# the required toolchain. 1.24 is the verified floor for that bootstrap: 1.24
# fetches 1.27, 1.22 fails with "toolchain not available". That needs network access at build time: a sealed
# builder (mock without --enable-network, koji) must vendor a toolchain.
BuildRequires:  golang >= 1.24
BuildRequires:  make
BuildRequires:  systemd-rpm-macros
Requires:       sudo >= 1.9.0
# /bin/kill, used by the unit's ExecReload. Not present in every minimal
# image, and without it `systemctl reload sudosrv` -- the documented way to
# apply a new TLS certificate without dropping connections -- fails.
Requires:       util-linux
# The package ships /etc/logrotate.d/sudosrv, and nothing rotated it: logrotate
# is not in the fedora base image, so on a minimal host the config sat inert
# while /var/log/sudosrv -- full session transcripts -- grew without bound and
# nothing reported a problem.
Requires:       logrotate
# Fedora's RPM generates "Requires: user(sudosrv)" and "group(sudosrv)" from the
# %%attr(...,sudosrv,sudosrv) entries in %%files. Nothing provided them, so the
# package could not be installed at all -- dnf refused the transaction with
# "nothing provides user(sudosrv)". Shipping the sysusers.d file is what
# generates the matching Provides, as well as being how the account gets made.
%{?sysusers_requires_compat}
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

%description
A high-performance, standalone I/O log server for sudo, written in Go. 
It is designed to be a fully compatible alternative to sudo's native 
sudo_logsrvd, capable of receiving and processing detailed I/O logs 
from any sudo client (version 1.9.0 and newer).

%package -n logsh
Summary:        Recording login shell for sudo I/O log servers
# logsh-install.sh drives every install and removal step, so what IT needs is a
# hard runtime requirement of this package: awk and grep as well as coreutils.
# coreutils alone was wrong -- on a minimal image without gawk the %%post would
# fail and the symlinks would never be created.
Requires:       coreutils
Requires:       gawk
Requires:       grep
Requires:       /bin/sh
# usermod, which changes login shells under the password file lock.
Requires:       shadow-utils
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
Recommends:     sudosrv

%description -n logsh
logsh is a multi-call login shell that records a user's terminal session to a
sudosrv log server, in the same sudoreplay-compatible format sudo produces.
/usr/sbin/lbash and /usr/sbin/lzsh are symlinks to it; the name it is invoked
under selects the real shell to run.

It belongs on every managed host, whereas the sudosrv daemon usually does not,
which is why it is a separate package. Installing it switches no account: see
%{_docdir}/logsh/logsh-deployment.md for the rollout and the mandatory
break-glass drill before deploying anywhere you cannot walk up to.

%prep
%setup -q

%build
# See the BuildRequires comment: the distro toolchain bootstraps the one this
# module actually needs.
export GOTOOLCHAIN=auto

# Generate protobuf code and resolve dependencies
make deps

# Built with the same flags as the other two formats rather than via `make
# build`, which leaves the binary unstripped (rpmlint: unstripped-binary-or-object)
# and diverges from what debian/rules and the PKGBUILD produce. CGO stays off
# throughout; see the logsh comment below.
export CGO_ENABLED=0
# -X stamps the version this package is being built as, so `-version` and
# `rpm -q` cannot disagree.
go build -trimpath -ldflags="-s -w -X main.appVersion=%{version}" -o sudosrv ./cmd/sudosrv
go build -trimpath -ldflags="-s -w -X main.appVersion=%{version}" -o logsh ./cmd/logsh

%install
# Install the binary
install -d %{buildroot}%{_bindir}
install -m 0755 sudosrv %{buildroot}%{_bindir}/sudosrv

# Install configuration file
install -d %{buildroot}%{_sysconfdir}/sudosrv
install -m 0640 packaging/config/sudosrv.yaml %{buildroot}%{_sysconfdir}/sudosrv/config.yaml

# Install systemd service file
install -d %{buildroot}%{_unitdir}
install -m 0644 packaging/systemd/sudosrv.service %{buildroot}%{_unitdir}/sudosrv.service

# Install logrotate configuration
install -d %{buildroot}%{_sysconfdir}/logrotate.d
install -m 0644 packaging/logrotate/sudosrv.logrotate %{buildroot}%{_sysconfdir}/logrotate.d/sudosrv

# Create directories for logs and cache
install -d %{buildroot}%{_localstatedir}/log/sudosrv
install -d %{buildroot}%{_localstatedir}/spool/sudosrv-cache

# Manual pages. The unit has always carried Documentation=man:sudosrv(8);
# until now nothing shipped one, so `systemd-analyze verify` reported the
# reference as broken and rpmlint reported no-manual-page.
install -D -m 0644 packaging/man/sudosrv.8 %{buildroot}%{_mandir}/man8/sudosrv.8

# Service account and state directories, from the same shared files Debian and
# Arch install. This replaces a hand-written groupadd/useradd in %%pre.
install -D -m 0644 %{SOURCE1} %{buildroot}%{_sysusersdir}/sudosrv.conf
install -D -m 0644 %{SOURCE2} %{buildroot}%{_tmpfilesdir}/sudosrv.conf

# --- logsh ------------------------------------------------------------------
# logsh is a login shell, so a dynamic linker that cannot resolve it prevents
# login rather than degrading it -- hence CGO_ENABLED=0 above.
install -D -m 0755 logsh %{buildroot}%{_sbindir}/logsh
install -D -m 0755 packaging/logsh/logsh-install.sh \
    %{buildroot}%{_libexecdir}/logsh/logsh-install.sh
# The script looks for the binary in /usr/sbin unless told otherwise, and
# Fedora's %%{_sbindir} is /usr/bin. The packaged copy is changed, so that it is
# right for the scriptlets and for an operator alike; grep fails the build if the
# line to change is gone.
sed -i 's|^SBINDIR="${SBINDIR:-/usr/sbin}"$|SBINDIR="${SBINDIR:-%{_sbindir}}"|' \
    %{buildroot}%{_libexecdir}/logsh/logsh-install.sh
grep -qxF 'SBINDIR="${SBINDIR:-%{_sbindir}}"' %{buildroot}%{_libexecdir}/logsh/logsh-install.sh
# 0644, not 0600: logsh runs as the logging-in user and must be able to read it.
install -D -m 0644 examples/logsh.yaml %{buildroot}%{_sysconfdir}/logsh/logsh.yaml
install -D -m 0644 docs/logsh-deployment.md \
    %{buildroot}%{_docdir}/logsh/logsh-deployment.md
install -D -m 0644 docs/logsh-forcecommand.md \
    %{buildroot}%{_docdir}/logsh/logsh-forcecommand.md
install -D -m 0644 packaging/man/logsh.8 %{buildroot}%{_mandir}/man8/logsh.8
# Delivery of the journals sessions left in the spool. One source file for all
# formats; the paths in its Exec lines are this format's.
install -d %{buildroot}%{_unitdir}
sed -e '/^Exec/s|@SBINDIR@|%{_sbindir}|' -e '/^Exec/s|@LIBEXECDIR@|%{_libexecdir}/logsh|' \
    packaging/systemd/logsh-deliver.service > %{buildroot}%{_unitdir}/logsh-deliver.service
chmod 0644 %{buildroot}%{_unitdir}/logsh-deliver.service
install -m 0644 packaging/systemd/logsh-deliver.timer %{buildroot}%{_unitdir}/logsh-deliver.timer

%pre
# Creates the account from the shared sysusers file, falling back to useradd on
# systems without systemd-sysusers. The hand-written groupadd/useradd this
# replaces produced the same account but generated no Provides, which is what
# made the package uninstallable.
%sysusers_create_compat %{SOURCE1}

%post
# Enable and start the service
%systemd_post sudosrv.service
# %%tmpfiles_create, not %%tmpfiles_create_compat -- the latter does not exist.
# An undefined RPM macro is left verbatim, so the scriptlet ran "%%tmpfiles_..."
# as a shell job spec and died with "fg: no job control", failing the whole
# transaction after the files were already unpacked.
# %%tmpfiles_create takes a RUNTIME path, unlike %%sysusers_create_compat which
# embeds the file's content at build time. Passing %%{SOURCE2} therefore baked
# the builder's own SOURCES directory into the shipped scriptlet, so every
# installed host ran `systemd-tmpfiles --create /.../rpmbuild/SOURCES/...` on a
# path that cannot exist there. The macro ends in `|| :`, so it failed silently
# and the entries were never applied -- masked only because %%files ships both
# directories with %%attr. Point at the installed file instead.
%tmpfiles_create %{_tmpfilesdir}/%{name}.conf
# rpm leaves an edited configuration with its old mode on upgrade. Say so rather
# than change a file the administrator owns.
case $(stat -c %%a %{_sysconfdir}/sudosrv/config.yaml 2>/dev/null) in
*[4567])
    echo "sudosrv: %{_sysconfdir}/sudosrv/config.yaml is world-readable. If it holds a secret, run:"
    echo "sudosrv:   chgrp sudosrv %{_sysconfdir}/sudosrv/config.yaml && chmod 0640 %{_sysconfdir}/sudosrv/config.yaml"
    ;;
esac

%preun
# Stop and disable the service
%systemd_preun sudosrv.service

%postun
# Clean up after service removal
%systemd_postun_with_restart sudosrv.service

%post -n logsh
# Put the machinery in place and switch NOBODY. A package that enabled itself
# would turn the first bad config into a fleet-wide lockout at upgrade time.
# Runs on install ($1 == 1) and upgrade ($1 == 2) alike; both are idempotent.
%{_libexecdir}/logsh/logsh-install.sh install
if ! %{_libexecdir}/logsh/logsh-install.sh verify; then
    echo "logsh: verification FAILED -- do not enable any account until this is fixed." >&2
fi
# The delivery timer is enabled only where a preset says so.
%systemd_post logsh-deliver.timer
exit 0

%preun -n logsh
# $1 == 0 is the final removal; 1 means an upgrade is replacing this version.
#
# Restoring accounts on upgrade would silently disable recording on every
# package update, so it is guarded. And this must be %%preun, not %%postun: by
# postun the binary and symlinks are gone, and any account still pointing at
# /usr/sbin/lbash has a login shell that does not exist.
if [ "$1" = 0 ]; then
    if ! %{_libexecdir}/logsh/logsh-install.sh uninstall; then
        echo "logsh: FAILED to restore account shells; check /etc/passwd for" >&2
        echo "logsh: accounts still pointing at %{_sbindir}/l*" >&2
        exit 1
    fi
fi
# Only the timer: stopping the service would cut off a delivery in progress.
%systemd_preun logsh-deliver.timer
exit 0

%postun -n logsh
%systemd_postun_with_restart logsh-deliver.timer

%posttrans -n logsh
# Where /usr/sbin is still a directory of its own, a host upgraded from a package
# that put logsh there has links, login shells among them, that lead nowhere once
# the old binary is gone. That has happened by now.
if [ "%{_sbindir}" != /usr/sbin ] && [ ! -L /usr/sbin ]; then
    for name in lsh lbash lzsh ldash logsh-entry; do
        link=/usr/sbin/$name
        if [ -L "$link" ] && [ "$(readlink "$link")" = logsh ] && [ ! -e "$link" ]; then
            ln -sfn %{_sbindir}/logsh "$link"
        fi
    done
fi

%files -n logsh
%{_sbindir}/logsh
%dir %{_libexecdir}/logsh
%{_libexecdir}/logsh/logsh-install.sh
%{_unitdir}/logsh-deliver.service
%{_unitdir}/logsh-deliver.timer
%dir %{_sysconfdir}/logsh
%config(noreplace) %{_sysconfdir}/logsh/logsh.yaml
%dir %{_docdir}/logsh
%doc %{_docdir}/logsh/logsh-deployment.md
%doc %{_docdir}/logsh/logsh-forcecommand.md
%{_mandir}/man8/logsh.8*

%files
%{_bindir}/sudosrv
# Not world-readable: it may hold api.auth_token. The daemon reads it through the
# group.
%config(noreplace) %attr(0640,root,sudosrv) %{_sysconfdir}/sudosrv/config.yaml
%{_unitdir}/sudosrv.service
%{_sysusersdir}/sudosrv.conf
%{_tmpfilesdir}/sudosrv.conf
%{_mandir}/man8/sudosrv.8*
%config(noreplace) %{_sysconfdir}/logrotate.d/sudosrv
# 0700, which rpmlint reports as non-standard-dir-perm, and deliberately so.
# These hold sudo I/O logs: complete terminal transcripts of privileged
# sessions, including anything typed while echo was off that the password
# filter did not catch. The daemon is the only reader, sudoreplay runs as root,
# and no other account has any business enumerating session directories, whose
# names alone disclose who ran what and when. Group or world access here would
# be the packaging equivalent of world-readable /var/log/audit.
%dir %attr(0700,sudosrv,sudosrv) %{_localstatedir}/log/sudosrv
%dir %attr(0700,sudosrv,sudosrv) %{_localstatedir}/spool/sudosrv-cache

%changelog
* Mon Dec 28 2026 Paul Kilar <pkilar@gmail.com> - 0.5.0-1
- ACTION REQUIRED: logsh.yaml is read strictly. record_users is mandatory
  ("record_users: []" records nobody) and unknown keys are errors, which
  make logsh refuse sessions. Run "logsh -validate" of the new release on
  each host before upgrading.
- ACTION REQUIRED: certificate sessions are recorded as unattributed until
  logsh.yaml names the SSH user CA in trusted_user_ca_keys.
- ACTION REQUIRED: the packaged plaintext listener is now 127.0.0.1:30343.
  A configuration file that was never edited is replaced, so remote clients
  can no longer connect. Configure TLS, or edit the file, before upgrading.
- ACTION REQUIRED: the sudosrv unit is sandboxed and has no capabilities.
  A port below 1024, a zoned link-local address or a directory outside
  /var/log/sudosrv and /var/spool/sudosrv-cache needs a drop-in.
- ACTION REQUIRED: the server refuses more configurations, among them
  tls_check_peer without tls_cacert_file, CBC cipher suites, group-writable
  iolog modes and a management API token shorter than 32 characters. Run
  "sudosrv -validate" as the service user.
- ACTION REQUIRED: upgrade a relay and the server it forwards to together,
  and repair empty or damaged seq files.
- logsh records streams of sessions without a terminal and of force_command
  routes, ends a session at once when recording fails under fail_closed, and
  checks who can tamper with its spool.
- logsh packages add logsh-deliver.service and logsh-deliver.timer, which
  deliver spooled journals. The timer is not enabled on a stock host: run
  "systemctl enable --now logsh-deliver.timer".
- Relay: journals are synced before a commit point, deleted only when the
  upstream has them, and parked as .rejected, .failed, .incomplete or
  .cut<n> where an operator has to look.
- Storage: the default layout is one directory deeper, completed timing
  files are 0400 by default, and session events moved from log.json to
  events.jsonl.
- Event log: command lines include their arguments, and more events are
  recorded.
- Commit points arrive 10 to 20 seconds after the records they cover, no
  longer at once for the first one.
- Management API: sessions are named by a random session_id, and paths and
  environment are no longer returned by default.
- The configuration is installed 0640 root:sudosrv, and logrotate creates
  the event log 0640.
- logsh ends the session of a certificate issued with the
  terminate-on-cert-expiry@cerberus extension when it expires, shows the
  expiry time and reminders on a terminal (session_expiration_reminders,
  session_expiration_timezone), and renews a session whose certificate
  also carries permit-session-renewal@cerberus.
- The server refuses info values longer than sudo_logsrv.proto(5) allows:
  255 bytes for user and group names, 1023 for submithost, 4095 for paths
  and commands.
- The full list is in docs/upgrade-notes.md of the source tree.

* Fri Sep 04 2026 Paul Kilar <pkilar@gmail.com> - 0.4.1-1
- logsh can strip a Kerberos realm from a certificate key ID before recording it
  as submituser: strip_cert_realms lists the realms to remove, so
  jsmith@CORP.EXAMPLE.COM is recorded as jsmith. Only realms listed are
  stripped, and logsh_cert_keyid always keeps the full principal, so the realm
  stays recoverable from every record. Unset -- the default -- records the key
  ID exactly as the certificate carried it, so no existing host changes

* Thu Sep 03 2026 Paul Kilar <pkilar@gmail.com> - 0.4.0-1
- BREAKING: logsh's server configuration now uses sudo's log_servers syntax.
  server.upstream_host and server.use_tls are replaced by server.log_servers,
  a list of host[:port][(tls)] entries tried in order; (tls) selects TLS and
  port 30344, its absence plaintext and 30343
- BREAKING: server.tls_cacert_file becomes server.ca_bundle, and
  server.tls_skip_verify becomes server.verify (default true)
- BREAKING: logsh no longer presents a TLS client certificate;
  server.tls_cert_file and server.tls_key_file are removed. Use a local sudosrv
  relay, which holds host credentials as root
- logsh contacts each configured server in order and uses the first that answers
- ACTION REQUIRED: /etc/logsh/logsh.yaml is not replaced on upgrade, and logsh
  REFUSES a login when its configuration is unusable. Roll out a converted
  logsh.yaml with or before this package. The package's own %%post check warns
  loudly on an unconverted host, naming each removed key and its replacement
  -- but the upgrade still succeeds; the next login on that host is refused
  until the config is converted
- Fix: logsh reports the fully qualified host name in submithost, matching what
  sudo records; it previously sent the kernel short name. %%{hostname} in
  local_storage.iolog_dir expands from this field, so sessions recorded after
  this upgrade land under FQDN-named paths where earlier ones used the short name

* Thu Aug 27 2026 Paul Kilar <pkilar@gmail.com> - 0.3.0-1
- logsh can run as an sshd ForceCommand, via a new /usr/sbin/logsh-entry
  multi-call name, so SSH sessions authenticating as root are recorded without
  changing root's login shell in /etc/passwd
- The client's requested command is routed through a literal allowlist, so sftp
  and modern scp keep working: internal-sftp is translated to the real
  sftp-server binary, and anything unmatched runs exactly as it would with no
  ForceCommand configured
- A session authenticated by an SSH certificate records the human in submituser
  rather than only root, alongside the certificate's serial, CA fingerprint and
  principals; a root login presenting a plain key is recorded as such
- The session runs the account's own shell from /etc/passwd, so enabling the
  recorder changes which shell runs on no host
- logsh -validate and -selftest check the new force_command section, and
  -selftest prints the shell a forced-command root session will actually run
- Uninstall refuses to remove /usr/sbin/logsh-entry while sshd's configuration
  still names it, following Include directives to find references outside
  /etc/ssh; --force overrides once the reference is gone
- Fix: the documentation said nested_sessions defaults to metadata, while the
  default is and always was record
- Removed: logsh -record, -shell and -wire. logsh records to a log server only;
  standalone local recording is gone

* Wed Aug 19 2026 Paul Kilar <pkilar@gmail.com> - 0.2.0-1
- logsh records standalone with -record, writing a sudoreplay-compatible I/O
  log locally and contacting no server; -wire additionally keeps the raw stream
- New wiredump command for decoding a journal or relay cache file
- Fix: terminal I/O was throttled to 100 messages/sec, which distorted recorded
  timings and delayed logout
- Fix: the legacy log file dropped the command's arguments and left lines and
  columns empty for a tty-less client
- Fix: a session from a terminal reporting no size recorded as 0x0, which
  sudoreplay refuses silently
- Sessions now carry source, runenv and submitenv, matching what C writes
- Both binaries report the version they were built as; it is no longer a
  literal in the source that drifts from the VERSION file
- The ldash multi-call name is retired; accounts already using it are restored
  on removal

* Mon Aug 17 2026 Paul Kilar <pkilar@gmail.com> - 0.1.0-1
- Install shared assets from packaging/ rather than per-format copies
- Ship manual pages for sudosrv(8) and logsh(8)
- Require util-linux for the unit's ExecReload
- Derive Version from the top-level VERSION file

* Sun Jun 15 2025 Paul Kilar <pkilar@gmail.com> - 0.1.0-1
- Initial RPM package for sudosrv
- Added systemd service integration
- Added logrotate configuration
- Created dedicated user account for service
