#!/bin/sh
# Sets up BoundGate on a Linux server with Docker: asks a few questions, writes
# the compose kit and its configuration into a directory, and starts it.
#
#   curl -fsSL https://raw.githubusercontent.com/swiftbird07/BoundGate-VPN/main/deploy/prod/setup.sh | sh
#
# or, to read it first:
#
#   curl -fsSLO https://raw.githubusercontent.com/swiftbird07/BoundGate-VPN/main/deploy/prod/setup.sh
#   less setup.sh && sh setup.sh
#
# The kinds of setup (docs/DEPLOY.md, docs/REVERSE-PROXY.md), by number or name:
#   1  aio-basic: control plane and a hub on one server, sharing port 443 (the
#      first server)
#   2  node: a subnet router, an exit node, another hub, or a workload endpoint
#   3  reverse-proxy: a node and beside it the reverse proxy module, nginx with
#      ModSecurity in front of this host's web services
#   4  module: the reverse proxy module for the node already set up here
#   5  aio-full: aio-basic and a reverse proxy on the same server, all on port
#      443; nginx owns TCP 443 and passes control plane and hub through, the
#      hub runs in a network of its own (deploy/prod/all-in-one/docker-compose.full.yml)
#
# It writes files in the directory you name and, if you say so, a cron file. It
# changes nothing else on the host, keeps every file that already exists, and
# can be run again. What it cannot do for you: the DNS record, the firewall
# (TCP and UDP 443), the OIDC application at your identity provider.
#
# After the kind and the directory it asks for the release channel the
# server follows, stable or beta (docs/RELEASES.md): its files, its image,
# its updates. A server set up before keeps the channel its files name. For
# a new one the default is stable once the stable channel's signed pointer
# names SETUP_FLOOR (below) or a later release, beta until then.
# BOUNDGATE_CHANNEL=stable or =beta answers it beforehand. What the
# channel's release does not know yet (the exit: block before v0.3.0) is
# neither asked for nor written.
#
# Settings for unusual cases: BOUNDGATE_REF (a tag or branch instead of the
# channel's release), BOUNDGATE_REPO (owner/name on GitHub), BOUNDGATE_KIT_URL
# (where deploy/prod is served from, release_keys among it),
# BOUNDGATE_RELEASES_URL (where the channels' pointers are read from,
# <url>/channel-<name>/<name>.json), BOUNDGATE_SETUP_INPUT (answers from a
# file, one per line, instead of the terminal: every question in the order
# it is asked; a file written for a release before 1.0 has to be adjusted).
set -eu

REPO=${BOUNDGATE_REPO:-swiftbird07/BoundGate-VPN}
PUBLIC_IMAGE=ghcr.io/swiftbird07/boundgate
RELEASES=${BOUNDGATE_RELEASES_URL:-https://github.com/$REPO/releases/download}
# the release keys the stable pointer is checked with: this script's own
# kit (main's, where the script comes from), not the files of a release
KEYS_URL=${BOUNDGATE_KIT_URL:-https://raw.githubusercontent.com/$REPO/main/deploy/prod}/release_keys
# SETUP_FLOOR: the oldest release whose kit and programs know everything
# this script writes for it. Stable is the default channel of a new server
# once its signed pointer names this release or a later one, and a release
# older than this is told what it is not given. Raise it only when setup.sh
# starts to write something an older release does not know (a new setting,
# a new file of the kit), to the first release that knows it; not with every
# release (that is update.sh's KIT_FLOOR, a different thing). v0.4.0: the
# all-in-one kit's control image and the control plane's geoip: block (v0.3.0
# has neither).
SETUP_FLOOR=v0.4.0

say() { printf '%s\n' "$*" >&2; }
# cleanup, at every end of the run: the terminal's echo while a secret is
# read, the temporary files, and while NEW_DIRS names them the directories
# the run made for DIR (deepest first; rmdir, so only while empty). Ctrl-C
# and TERM end the run through exit, so that it runs under dash too, which
# skips the EXIT trap of a shell a signal ends.
ECHO_OFF=; TMPD=; NEW_DIRS=
cleanup() {
  # a signal in the middle of `IFS= read` finds IFS empty there
  IFS=' '
  [ -z "$ECHO_OFF" ] || stty echo <&3 2>/dev/null || :
  [ -z "$TMPD" ] || rm -rf "$TMPD"
  for _d in $NEW_DIRS; do rmdir "$_d" 2>/dev/null || break; done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
die() { printf 'setup: %s\n' "$*" >&2; exit 1; }

# ---- questions: from the terminal, also when the script itself arrives on stdin ----
open_input() {
  if [ -n "${BOUNDGATE_SETUP_INPUT:-}" ]; then exec 3<"$BOUNDGATE_SETUP_INPUT"
  elif [ -t 0 ]; then exec 3<&0
  elif (exec 3</dev/tty) 2>/dev/null; then exec 3</dev/tty
  else die "there is no terminal to ask questions on; download the script and run it: sh setup.sh"
  fi
}
# ask VAR QUESTION DEFAULT PATTERN [HINT]: repeats until the answer matches PATTERN (an ERE)
ask() {
  while :; do
    if [ -n "$3" ]; then printf '%s [%s]: ' "$2" "$3" >&2; else printf '%s: ' "$2" >&2; fi
    IFS= read -r _a <&3 || die "no more answers (asked: $2)"
    [ -n "$_a" ] || _a=$3
    if printf '%s\n' "$_a" | grep -Eq "$4"; then eval "$1=\$_a"; return; fi
    say "   ${5:-that does not look right}"
  done
}
confirm() { # confirm QUESTION DEFAULT(y|n)
  ask _yn "$1 (y/n)" "$2" '^[YyNn]$' "y or n"
  case "$_yn" in [Yy]) return 0 ;; *) return 1 ;; esac
}
secret() { # secret VAR QUESTION: not echoed; may stay empty
  printf '%s: ' "$2" >&2
  if [ -t 3 ]; then ECHO_OFF=1; stty -echo <&3; fi
  IFS= read -r _s <&3 || _s=
  if [ -t 3 ]; then stty echo <&3; ECHO_OFF=; say ""; fi
  eval "$1=\$_s"
}

# DNS names are case-insensitive, the control plane, the mux and the reverse
# proxy compare them in lower case (registry.HostName refuses capitals)
lower() { printf '%s' "$1" | tr 'A-Z' 'a-z'; }
HOSTNAME_RE='^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$'
NAME_RE='^[A-Za-z0-9][A-Za-z0-9._-]*$'
URL_RE='^https://[A-Za-z0-9._~:/%-]+$'
CIDR_RE='^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$'
IP4_RE='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}'
DNS_RE="^(none|$IP4_RE([ ,]+$IP4_RE)*)\$"

# keep FILE if it exists; otherwise write stdin to it
# A link at the name is never written through: on a later run state/control
# belongs to the control plane, and a link it put there (dangling, so -e is
# false) would have root create a file where it points, with a secret in
# it. A link to nothing is said as such and left alone; noclobber makes the
# write itself refuse a link to nothing that came in the meantime.
write_new() {
  if [ -L "$1" ] && [ ! -e "$1" ]; then say "   NOT written $1: it is a link to nothing (remove it and run setup again)"; cat >/dev/null
  elif [ -e "$1" ]; then say "   kept    $1"; cat >/dev/null
  else (set -C; cat > "$1") || die "could not write $1"; say "   wrote   $1"; fi
}
# the user the control plane (and lego) run as in the all-in-one kit; nodes and
# the hub run as root, but without CAP_DAC_OVERRIDE, so root must own their files
CONTROL_UID=65532
# the node's worker under privilege separation (privsep.user in node.yaml)
WORKER_UID=65531
# the reverse proxy module beside a node (module_uid in node.yaml)
MODULE_UID=65533
# own UID DIR...: hands directories (relative to the kit directory) to UID. As
# root with chown; otherwise with the kit's node image (its busybox has chown;
# the control image has no program but its own), since whoever may use docker
# may do that anyway.
# Only a directory that is not UID's yet, on the first run: later, what is in
# it is the containers' doing. A worker of privilege separation may create
# files in its node's state directory, and one under a name of the parent's
# that a second run handed to root would pass for the parent's own. -h: a
# link in the tree is changed itself, never what it points to.
own() {
  u=$1; shift
  todo=
  for d in "$@"; do
    [ "$(ls -nd "$d" 2>/dev/null | awk '{print $3}')" = "$u" ] || todo="$todo $d"
  done
  [ -n "$todo" ] || return 0
  # shellcheck disable=SC2086 # the kit's own directory names, without spaces
  set -- $todo
  if [ "$(id -u)" = 0 ]; then chown -hR "$u:$u" "$@" || die "cannot hand $* to user $u"; return; fi
  img=$(sed -n 's/^BOUNDGATE_IMAGE=//p' .env | tail -1)
  [ -n "$img" ] || die "no BOUNDGATE_IMAGE in $DIR/.env"
  docker run --rm --network none --user 0:0 --cap-drop ALL --cap-add CHOWN --cap-add DAC_READ_SEARCH -v "$DIR:/kit" -w /kit --entrypoint chown "$img" -hR "$u:$u" "$@" \
    || die "cannot hand $* to user $u (run this as root, or: sudo chown -hR $u:$u $*)"
}
# identity_question: a node that is set up a second time usually wants one
# thing the questions above do not offer - a new device key. Changing
# key_kind is the common reason (a TPM that was forgotten), a revoked node
# the other. Never by deleting the state directory: under a running daemon
# that leaves the process writing into an unlinked directory.
identity_question() {
  [ "$KIND" != 1 ] || return 0
  svc=node
  kind=
  for f in device.tpm device.sekey device.key; do
    [ -e "state/$f" ] || continue
    case $f in
      device.tpm) kind="in this machine's TPM" ;;
      device.sekey) kind="in the Secure Enclave" ;;
      device.key) kind="a software key in state/device.key" ;;
    esac
    break
  done
  [ -n "$kind" ] || return 0
  say ""
  say "This node already has an identity: $kind."
  say "A new one means enrolling again, an administrator approving it again, and revoking"
  say "the old node in the admin UI. Say no if you only want to change the configuration."
  confirm "Give this node a new identity?" n || return 0
  docker compose up -d "$svc" >/dev/null 2>&1 || true
  if ! docker compose exec -T "$svc" boundgatectl down >/dev/null 2>&1; then
    say "   the node does not answer at its socket. Start it, then:"
    say "     cd $DIR && docker compose exec $svc boundgatectl down && docker compose exec $svc boundgatectl reset -new-identity"
    return 0
  fi
  docker compose exec -T "$svc" boundgatectl reset -new-identity >/dev/null \
    || die "the node did not give up its identity (run the command by hand to see why: docker compose exec $svc boundgatectl reset -new-identity)"
  NEW_IDENTITY=1
  say "   done; the node opens a new key as soon as its service is back"
}

# system_users UID...: offer to give the uids the containers run as a name on
# this host. They exist only as numbers otherwise, which makes `ls -l` in the
# kit unreadable and leaves the uid free for another service later. A user
# that *operates* the stack is deliberately not offered: it would need the
# docker group, which is root on this host anyway (docs/DEPLOY.md).
system_users() {
  [ "$(id -u)" = 0 ] || return 0
  command -v useradd >/dev/null 2>&1 || command -v adduser >/dev/null 2>&1 || return 0
  need=
  for u in "$@"; do
    id -u "$u" >/dev/null 2>&1 || need="$need $u"
  done
  [ -n "$need" ] || return 0
  say ""
  say "The containers run as unprivileged accounts that exist only as numbers here:$need."
  confirm "Create system users for them (no home directory, no login shell)?" y || return 0
  for u in $need; do
    name=boundgate
    [ "$u" = 65531 ] && name=boundgate-node
    [ "$u" = 65532 ] && name=boundgate-control
    [ "$u" = 65533 ] && name=boundgate-proxy
    if id -u "$name" >/dev/null 2>&1; then say "   kept    user $name"; continue; fi
    if command -v useradd >/dev/null 2>&1; then
      useradd --system --no-create-home --shell /usr/sbin/nologin --uid "$u" "$name" 2>/dev/null \
        || { say "   could not create $name (uid $u); the numbers stay"; continue; }
    else
      adduser --system --no-create-home --shell /usr/sbin/nologin --uid "$u" --disabled-login "$name" >/dev/null 2>&1 \
        || { say "   could not create $name (uid $u); the numbers stay"; continue; }
    fi
    say "   wrote   user $name (uid $u)"
  done
}

# networkd_keep_rules: systemd-networkd removes every policy rule and route it
# did not make itself when it starts, and an unattended upgrade restarts it.
# With reply_via_arrival those are the rules that lead into the tunnel: the
# tunnel stands and the host's own traffic misses it (Martins-NAS 2026-11-17,
# pCore 2026-11-22; #38). The node puts them back, the drop-in keeps them.
networkd_keep_rules() {
  command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-networkd 2>/dev/null || return 0
  dir=${BOUNDGATE_NETWORKD_DIR:-/etc/systemd/networkd.conf.d}
  f=$dir/boundgate.conf
  if [ -e "$f" ]; then say "   kept    $f"; return 0; fi
  say ""
  say "systemd-networkd runs here. Every time it starts (a security update restarts it) it removes"
  say "routing rules and routes it did not make itself, the node's among them (docs/ARRIVAL.md)."
  confirm "Write $f so that it leaves them alone?" y || return 0
  if mkdir -p "$dir" 2>/dev/null && printf '[Network]\nManageForeignRoutingPolicyRules=no\nManageForeignRoutes=no\n' > "$f" 2>/dev/null; then
    say "   wrote   $f (takes effect at networkd's next start)"
  else
    say "   could not write $f: write it as root (docs/ARRIVAL.md)"
  fi
}

# kit PATH-IN-deploy/prod: downloads to $GOT. Not in a pipeline: a failed download must stop everything
kit() {
  GOT=$TMPD/$(basename "$1")
  curl -fsSL --proto '=https,file' -o "$GOT" "$KIT/$1" && [ -s "$GOT" ] || die "cannot download $KIT/$1"
}

# newer CURRENT CANDIDATE: is CANDIDATE a later version than CURRENT? (as update.sh)
newer() {
  a=${1#v}; b=${2#v}
  for i in 1 2 3; do
    x=$(echo "$a" | cut -d. -f$i); y=$(echo "$b" | cut -d. -f$i)
    case "$x$y" in *[!0-9]*|'') return 1 ;; esac
    [ "$y" -gt "$x" ] && return 0; [ "$y" -lt "$x" ] && return 1
  done
  return 1
}

# stable_default: CH_DEFAULT, the default of the channel question. stable
# once the stable channel's release is SETUP_FLOOR or later, beta until then:
# an older stable lacks what this script sets up. Its version comes from the
# channel's signed pointer only, checked as update.sh checks it (the release
# keys of the kit, namespace boundgate-channel); a pointer that cannot be
# read or does not verify leaves beta, and says so. STABLE_BAD: why a
# pointer that was read is not believed (choose_channel then refuses stable).
stable_default() {
  CH_DEFAULT=beta; STABLE_VERIFIED=; STABLE_BAD=
  sp=$TMPD/stable.json
  if ! command -v ssh-keygen >/dev/null 2>&1; then
    say "   (ssh-keygen is missing, so the stable channel's signed pointer cannot be checked: beta is the default)"
    return 0
  fi
  # -Y verify came with OpenSSH 8.1; an older one lists no -Y in its usage
  if ! ssh-keygen '-?' 2>&1 | grep -q -- '-Y verify'; then
    say "   (ssh-keygen here cannot verify signatures (OpenSSH before 8.1), so the stable channel's pointer cannot be checked: beta is the default)"
    return 0
  fi
  if ! curl -fsSL --proto '=https,file' --max-time 60 -o "$sp" "$RELEASES/channel-stable/stable.json" \
     || ! curl -fsSL --proto '=https,file' --max-time 60 -o "$sp.sig" "$RELEASES/channel-stable/stable.json.sig" \
     || ! curl -fsSL --proto '=https,file' --max-time 60 -o "$TMPD/release_keys" "$KEYS_URL"; then
    say "   (the stable channel's signed pointer could not be read: beta is the default)"
    return 0
  fi
  grep -v '^[[:space:]]*#' "$TMPD/release_keys" | grep . | sed 's/^/boundgate-release /' > "$TMPD/allowed" || true
  if ! [ -s "$TMPD/allowed" ] || ! ssh-keygen -Y verify -f "$TMPD/allowed" -I boundgate-release -n boundgate-channel -s "$sp.sig" < "$sp" >/dev/null 2>&1; then
    STABLE_BAD="does not verify against the release keys here"
    say "   (the stable channel's pointer $STABLE_BAD: beta is the default)"
    return 0
  fi
  if ! grep -q '"type": *"boundgate-channel"' "$sp" || ! grep -q '"channel": *"stable"' "$sp"; then
    STABLE_BAD="is not one of channel stable"
    say "   (the signed pointer at channel-stable $STABLE_BAD: beta is the default)"
    return 0
  fi
  sv=$(sed -n 's/.*"version": *"\(v[0-9][0-9.]*\)".*/\1/p' "$sp" | head -1)
  if ! printf '%s' "$sv" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
    STABLE_BAD="names no release"
    say "   (the stable channel's pointer $STABLE_BAD: beta is the default)"
    return 0
  fi
  # choose_channel takes the release from this verified copy if stable it is
  STABLE_VERIFIED=$sv
  if newer "$sv" "$SETUP_FLOOR"; then
    say "   (stable is still $sv; beta is the default until stable reaches $SETUP_FLOOR)"
    return 0
  fi
  CH_DEFAULT=stable
}

main() {
  [ "$(uname -s)" = Linux ] || die "this sets up a Linux server; for a Mac there is the app (docs/MACOS-APP.md)"
  for t in curl grep sed; do command -v $t >/dev/null 2>&1 || die "$t is needed"; done
  docker compose version >/dev/null 2>&1 || die "docker with the compose plugin is needed (https://docs.docker.com/engine/install/), and this user must be allowed to use it"
  [ -e /dev/net/tun ] || say "note: /dev/net/tun is missing; a node cannot make its tunnel device without it (modprobe tun)"
  case "${BOUNDGATE_CHANNEL:-}" in ''|beta|stable) ;; *) die "BOUNDGATE_CHANNEL must be beta or stable, not $BOUNDGATE_CHANNEL" ;; esac
  open_input
  TMPD=$(mktemp -d)

  say ""
  say "BoundGate setup"
  say ""
  say "  1  aio-basic: control plane and hub on this server (the first server of an installation)"
  say "  2  node: a node on this server: subnet router, exit node, another hub, or workload endpoint"
  say "  3  reverse-proxy: a new reverse proxy on this server: a node, and beside it the reverse proxy"
  say "     module (nginx with ModSecurity in front of its web services, run from the control plane)"
  say "  4  module: the reverse proxy module for the node already set up on this server (it keeps its identity)"
  say "  5  aio-full: control plane, hub and a reverse proxy on this server, all on port 443; nginx serves"
  say "     the sites and passes the control plane and the hub through"
  ask KIND "What do you want to set up?" 1 '^([1-5]|aio-basic|node|reverse-proxy|module|aio-full)$' "1 to 5, or its name"
  case "$KIND" in aio-basic) KIND=1 ;; node) KIND=2 ;; reverse-proxy) KIND=3 ;; module) KIND=4 ;; aio-full) KIND=5 ;; esac
  # aio-full is aio-basic in the directory, with the hub in a network of its
  # own, and a reverse proxy (3) in its proxy/
  FULL=
  if [ "$KIND" = 5 ]; then FULL=1; KIND=1; full_preflight; fi
  ask DIR "Directory for the configuration and state" /opt/boundgate '^/[A-Za-z0-9._/-]+$' "an absolute path without spaces"
  # the directories made here, DIR and parents it lacked, go again when the
  # run stops before the channel and its files are settled (choose_channel)
  _p=$DIR
  while [ ! -d "$_p" ]; do NEW_DIRS="$NEW_DIRS $_p"; _p=$(dirname "$_p"); done
  mkdir -p "$DIR" || die "cannot create $DIR"
  cd "$DIR"
  # what the questions below may set (set -u: next_steps reads them)
  # CONTROL_ADDR: aio-full's proxy node only, never from the environment
  NEW_IDENTITY=; PROFILE=; PROFILES_DIR=; RESOLVER=; HUB_ROLE=1; HUB_DNS=; PUBLIC=; NODE_HUB=; NODE_EXIT=; CONTROL_ADDR=
  # a hub that is an exit (exit_questions), the MaxMind key aio-full asks once, the module's secrets (setup_proxy)
  EXIT_PRIORITY=0; EXIT_CAPACITY=1000; EXIT_MODE=failover; SECRETS_LEFT=; MAXMIND_ASKED=; FULL_MAXMIND=
  # a reverse proxy kit of v0.2.0 ran the proxy as a node of its own; it is
  # moved by hand, not set up over (docs/REVERSE-PROXY.md)
  if [ -e reverse-proxy.yaml ] && [ ! -e docker-compose.reverse-proxy.yml ]; then
    die "$DIR holds a reverse proxy of v0.2.0, which ran as a node of its own. Move it to the module as docs/REVERSE-PROXY.md (\"From a reverse proxy of v0.2.0\") says; this changes nothing here"
  fi
  # 4, or 3 over a node set up here: the module joins the node, which stays
  # as it is. Inside, both are kind 3 from here on
  ADD_TO_NODE=
  if [ "$KIND" = 4 ]; then
    [ -e node.yaml ] || die "there is no node in $DIR: give the directory of the node, or choose 3 for a new one with the reverse proxy"
    KIND=3; ADD_TO_NODE=1
  elif [ "$KIND" = 3 ] && [ -e node.yaml ]; then
    say "A node is set up in $DIR already: the reverse proxy joins it (as with 4)."
    ADD_TO_NODE=1
  fi
  # aio-full over an aio-basic would keep its hub.yaml, mux.yaml and
  # control.yaml and put the hub into a network of its own: every tunnel
  # cut, and nginx without TCP 443. The move is by hand (docs/DEPLOY.md)
  if [ -n "$FULL" ] && [ -e docker-compose.yml ] && [ ! -e docker-compose.full.yml ]; then
    die "$DIR holds an aio-basic setup; setup.sh does not move it to aio-full (docs/DEPLOY.md, aio-full). Choose another directory, or 1 to run aio-basic again"
  fi
  if [ -n "$ADD_TO_NODE" ]; then
    confirm "The reverse proxy joins the node in $DIR: its node.yaml and .env get one line each, the node restarts. Continue?" y || exit 0
  elif [ -e docker-compose.yml ]; then
    confirm "There is a setup in $DIR already. Existing files are kept, missing ones written. Continue?" n || exit 0
  fi
  choose_channel
  NEW_DIRS=
  TPM=softkey
  tpm_device() { if [ $TPM = tpm2 ]; then sed 's|^      # - /dev/tpmrm0:/dev/tpmrm0|      - /dev/tpmrm0:/dev/tpmrm0|'; else cat; fi; }
  if [ -z "$ADD_TO_NODE" ]; then
    if [ -e /dev/tpmrm0 ] && confirm "This machine has a TPM. Keep the node's device key in it? (the key then cannot be copied off this machine)" y; then TPM=tpm2; fi
    identity_question
  fi

  if [ "$KIND" = 1 ]; then setup_control
  elif [ "$KIND" = 3 ]; then
    if [ -z "$ADD_TO_NODE" ]; then say ""; say "No node here yet: one is set up first, and the reverse proxy joins it."; setup_node; fi
    setup_proxy
  else setup_node; fi

  updates_question
  install_updates boundgate-update 0
  set_owners

  if [ -n "$FULL" ]; then
    # the reverse proxy: kind 3 in a directory of its own, so that its
    # node's kit, state and updates are those of any reverse proxy
    MAIN_DIR=$DIR; DIR=$DIR/proxy
    say ""
    say "== the reverse proxy and its node, in $DIR"
    mkdir -p "$DIR" || die "cannot create $DIR"
    cd "$DIR"
    KIND=3; ADD_TO_NODE=
    identity_question
    if [ -e node.yaml ]; then ADD_TO_NODE=1; else setup_node; fi
    setup_proxy
    install_updates boundgate-update-proxy 30
    set_owners
    KIND=1; DIR=$MAIN_DIR
    cd "$DIR"
  fi

  say ""
  if confirm "Start it now?" y; then
    start_kit "$DIR"
    # the mux has left TCP 443 to nginx by now (mux.yaml: no_tcp)
    [ -z "$FULL" ] || start_kit "$DIR/proxy"
    STARTED=1
  else STARTED=; fi
  next_steps
}

# choose_channel: CHANNEL, and with it the release whose files are set up
# (REF, KIT) and the image tag (TAG), so that kit files, images, update.env
# and the daemons' update: line follow one channel. Asked unless
# BOUNDGATE_CHANNEL answers it. A server set up before keeps the channel its
# files name: that is the default, and another answer stops, since the kept
# update.env and configuration would go on following the old one (the
# channel is changed by hand: docs/DEPLOY.md, Which channel). A new server:
# stable once the stable channel's signed pointer names SETUP_FLOOR or a
# later release (stable_default), beta for one that should have every
# release first (docs/RELEASES.md, Channels). Stable is not set up from a
# pointer stable_default found not to verify
choose_channel() {
  KEPT=$(kept_channel "$DIR" ${FULL:+"$DIR/proxy"}) || exit 1
  STABLE_VERIFIED=; STABLE_BAD=
  if [ -n "${BOUNDGATE_CHANNEL:-}" ]; then
    CHANNEL=$BOUNDGATE_CHANNEL
    case "$CHANNEL" in beta|stable) ;; *) die "BOUNDGATE_CHANNEL must be beta or stable, not $CHANNEL" ;; esac
  else
    say ""
    say "Release channel: stable gets a line after it ran on beta for at least six weeks, and only fixes after that;"
    say "beta gets every release first (docs/RELEASES.md)."
    if [ -n "$KEPT" ]; then
      CH_DEFAULT=$KEPT
      say "   (the server in $DIR follows $KEPT)"
    else
      stable_default
    fi
    ask CHANNEL "Which channel should this server follow? (stable/beta)" "$CH_DEFAULT" '^(stable|beta)$' "stable or beta"
    # stable_default read stable's pointer and did not believe it: update.sh
    # would refuse it as well, after the files were written
    [ "$CHANNEL" != stable ] || [ -z "$STABLE_BAD" ] \
      || die "the stable channel's pointer at $RELEASES/channel-stable $STABLE_BAD, so this server is not set up on stable: answer beta, or check BOUNDGATE_RELEASES_URL and the release_keys of the kit and run this again; nothing was changed"
  fi
  [ -z "$KEPT" ] || [ "$CHANNEL" = "$KEPT" ] \
    || die "the server in $DIR follows $KEPT, and setup.sh keeps the files it finds: it does not move a server to $CHANNEL. To change the channel: BOUNDGATE_CHANNEL=$CHANNEL in update.env and update: {channel: $CHANNEL} in node.yaml or hub.yaml (docs/DEPLOY.md, Which channel), then run this again; nothing was changed"
  TAG=latest; [ "$CHANNEL" != stable ] || TAG=stable   # the image tag that follows the channel; latest is beta
  REF=${BOUNDGATE_REF:-}
  if [ -z "$REF" ] && [ "$CHANNEL" = stable ] && [ -n "$STABLE_VERIFIED" ]; then
    # the pointer stable_default verified: not read a second time
    REF=$STABLE_VERIFIED
  elif [ -z "$REF" ]; then
    # the pointer only picks the files here: update.sh verifies its signature
    # before anything is pulled, and starts no older than this release
    ptr=$(curl -fsSL --proto '=https,file' "$RELEASES/channel-$CHANNEL/$CHANNEL.json") || die "cannot read channel $CHANNEL from $RELEASES"
    REF=$(printf '%s\n' "$ptr" | sed -n 's/.*"version": *"\(v[0-9][0-9.]*\)".*/\1/p' | head -1)
    printf '%s' "$REF" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || die "channel $CHANNEL names no release"
  fi
  KIT=${BOUNDGATE_KIT_URL:-https://raw.githubusercontent.com/$REPO/$REF/deploy/prod}
  say ""
  say "Setting up the files of $REF, channel $CHANNEL"
  # what this script writes that an older release does not know is left out
  # (the exit: block came with v0.3.0); its example says what it knows
  kit node/node.yaml.example
  EXIT_KNOWN=; ! grep -qx '# exit:' "$GOT" || EXIT_KNOWN=1
  if printf '%s' "$REF" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' && newer "$REF" "$SETUP_FLOOR"; then
    say "   note: $REF is older than what this script writes for ($SETUP_FLOOR): what $REF does not know is not asked for nor written"
  fi
}

# kept_channel DIR...: the channel the kit files kept in these directories
# name: BOUNDGATE_CHANNEL in update.env, the update: line of node.yaml or
# hub.yaml (flow or block style). Files there that name none follow beta,
# which is what update.sh and the daemons take without a setting. Nothing
# when there are no such files; stops when they name two channels
kept_channel() {
  _k=; _any=; CR=$(printf '\r')
  for d in "$@"; do
    for f in "$d/update.env" "$d/node.yaml" "$d/hub.yaml"; do
      [ -f "$f" ] || continue
      _any=1
      # a file that cannot be read names no channel: not beta either
      [ -r "$f" ] || die "cannot read $f, which names the channel the server follows: run this as a user who can read it; nothing was changed"
      case $f in
        # read as update.sh reads it: sourced (in a subshell of its own, and
        # without the BOUNDGATE_CHANNEL this script was given); one that does
        # not source stops update.sh as well
        */update.env) _c=$( (unset BOUNDGATE_CHANNEL; . "$f" >/dev/null 2>&1 || exit 1; printf '%s' "${BOUNDGATE_CHANNEL:-}") ) \
                        || die "cannot read $f: it does not run as a shell file, as update.sh reads it (sh -n $f says where); fix it and run this again, nothing was changed" ;;
        # update: {channel: X} (only inside the braces: not a comment behind
        # them), or update: with "  channel: X" below it
        *) _c=$(tr -d '\r' < "$f" | sed -nE -e 's/^update: *\{[^}#]*channel: *["'\'']?([A-Za-z]+).*/\1/p' \
                -e '/^update: *(#.*)?$/,/^[^ #]/ s/^ +channel: *["'\'']?([A-Za-z]+).*/\1/p') ;;
      esac
      for c in $_c; do
        case "$c" in
          beta|stable) ;;
          # a carriage return (Windows line ends) is said, not printed
          *"$CR") die "$f names the channel $(printf '%s' "$c" | tr -d '\r') with a carriage return after it (Windows line ends): beta or stable without one (docs/RELEASES.md, Channels)" ;;
          *) die "$f names the channel $c: beta or stable (docs/RELEASES.md, Channels)" ;;
        esac
        [ -z "$_k" ] || [ "$_k" = "$c" ] || die "the kept files in $d name two channels, $_k and $c ($f): make them one (docs/DEPLOY.md, Which channel) and run this again; nothing was changed"
        _k=$c
      done
    done
  done
  [ -n "$_k" ] || [ -z "$_any" ] || _k=beta
  printf '%s' "$_k"
}

# full_preflight: what aio-full needs beyond aio-basic
full_preflight() {
  # docker-compose.full.yml takes the hub out of the host's network with !reset
  v=$(docker compose version --short 2>/dev/null | sed 's/^v//') || v=
  case "$v" in
    [0-9]*.[0-9]*)
      maj=${v%%.*}; rest=${v#*.}; min=${rest%%.*}
      case "$maj$min" in *[!0-9]*) ;; *)
        if [ "$maj" -lt 2 ] || { [ "$maj" = 2 ] && [ "$min" -lt 24 ]; }; then
          die "aio-full needs Docker Compose 2.24 or later; this is $v"
        fi ;;
      esac ;;
  esac
  # the hub's network; one Docker made for it before is no conflict
  if command -v ip >/dev/null 2>&1 && ip -4 route show 2>/dev/null | overlaps_hub_net && ! docker network inspect boundgate-hub >/dev/null 2>&1; then
    die "172.31.254.0/29, the hub's network in aio-full, is taken on this host (ip -4 route). Free it, or set up aio-basic and change the addresses by hand (deploy/prod/all-in-one/docker-compose.full.yml names the four files)"
  fi
}

# overlaps_hub_net: whether a route of `ip -4 route show` (stdin) shares an
# address with 172.31.254.0/29: one inside it, and one around it
# (172.31.240.0/20, a cloud's private network) alike
overlaps_hub_net() {
  awk 'function ip(a,  p) { split(a, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
    BEGIN { hub = ip("172.31.254.0"); found = 1 }
    $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ {
      n = split($1, f, "/"); bits = (n == 2) ? f[2] + 0 : 32; if (bits > 29) bits = 29
      size = 2 ^ (32 - bits)
      if (int(ip(f[1]) / size) == int(hub / size)) found = 0
    }
    END { exit found }'
}

# start_kit DIR: the containers of one kit
start_kit() {
  (cd "$1" && { [ "$UPD" = 1 ] || docker compose pull; } && docker compose up -d) || die "the containers in $1 did not start (the message is above)"
}

# ---- how this server gets new versions ----
updates_question() {
  say ""
  say "Updates:"
  say "  1  signed releases: update.sh checks the release signature on this server and pins the image"
  say "     by its digest when it runs: by hand, or nightly by cron (asked next) (recommended)"
  say "  2  the image tag of the channel ('$TAG'): docker compose pull, Dockhand, Watchtower. Simple; this server then"
  say "     runs whatever the tag points at: it trusts the registry and whoever can push to it, and"
  say "     checks no signature (docs/SECURITY.md R99). Only if you have a reason"
  ask UPD "How should this server be updated?" 1 '^[12]$' "1 or 2"
  if [ "$UPD" = 1 ]; then
    for t in jq ssh-keygen; do command -v $t >/dev/null 2>&1 || die "update.sh needs $t (packages jq and openssh-client): install it and run this again, or choose 2"; done
  fi
}

# install_updates CRON MINUTES: update.sh, its settings and the image of the
# kit in this directory; the nightly job as /etc/cron.d/CRON, MINUTES after
# the others (two kits on one server do not pull at the same minute)
install_updates() {
  kit update.sh; write_new update.sh < "$GOT"; chmod +x update.sh
  # the channel, and the release these files came from: update.sh starts no older than that
  grep -qs '^BOUNDGATE_CHANNEL=' update.env || echo "BOUNDGATE_CHANNEL=$CHANNEL" >> update.env
  if printf '%s' "$REF" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' && ! grep -qs '^BOUNDGATE_MIN_RELEASE=' update.env; then
    echo "BOUNDGATE_MIN_RELEASE=$REF" >> update.env
  fi
  kit release_keys; write_new release_keys < "$GOT"
  touch .env; chmod 600 .env
  if [ "$UPD" = 2 ]; then
    IMG=$PUBLIC_IMAGE
    grep -q '^BOUNDGATE_IMAGE=' .env || echo "BOUNDGATE_IMAGE=$IMG:$TAG" >> .env
    # so have the control plane and the mux, where the kit's compose file runs
    # them from it (#22; an all-in-one kit of an older release does not)
    if [ "$KIND" = 1 ] && grep -qF '${BOUNDGATE_CONTROL_IMAGE' docker-compose.yml; then
      grep -q '^BOUNDGATE_CONTROL_IMAGE=' .env || echo "BOUNDGATE_CONTROL_IMAGE=$IMG-control:$TAG" >> .env
    fi
    # the reverse proxy module has an image of its own
    [ "$KIND" != 3 ] || grep -q '^BOUNDGATE_PROXY_IMAGE=' .env || echo "BOUNDGATE_PROXY_IMAGE=$IMG-reverse-proxy:$TAG" >> .env
  else
    say "== checking channel $CHANNEL's release and pulling its image"
    ./update.sh pin || die "update.sh could not verify or pull the release (its message is above); nothing was started"
    cron=/etc/cron.d/$1
    if [ -d /etc/cron.d ] && [ -w /etc/cron.d ] && [ ! -e "$cron" ] && confirm "Install a nightly update check ($cron)?" y; then
      [ -n "${CRON_MINUTE:-}" ] || CRON_MINUTE=$(( $(date +%s) % 60 ))
      printf '# BoundGate: signed updates (%s/update.sh). Output is mailed by cron only when something was updated or failed.\n%d 3 * * * root cd %s && ./update.sh -q\n' "$DIR" "$(( (CRON_MINUTE + $2) % 60 ))" "$DIR" > "$cron"
      say "   wrote   $cron"
    fi
  fi
}

# set_owners: the containers do not run with root's privileges over files
# (docker-compose.yml): their directories must belong to the user each one
# runs as
set_owners() {
  if [ "$KIND" = 1 ]; then
    HAVE_SECRET=; [ ! -s state/control/oidc.secret ] || HAVE_SECRET=1
    system_users "$CONTROL_UID" "$WORKER_UID"
    own "$CONTROL_UID" state/control state/certs logs/control
    own 0 state/hub logs/hub
  else
    if [ "$KIND" = 3 ]; then system_users "$WORKER_UID" "$MODULE_UID"; else system_users "$WORKER_UID"; fi
    own 0 state logs
    # the reverse proxy module reads the token files itself, as its user
    # (docs/REVERSE-PROXY.md); its state and logs it takes over at start
    [ "$KIND" != 3 ] || own "$MODULE_UID" secrets proxy-state proxy-logs
  fi
}

setup_control() {
  say ""
  say "The control plane needs a DNS name that points at this server; admins open it in the browser,"
  say "and it gets a Let's Encrypt certificate through port 443."
  ask NAME "DNS name of this server" "" "$HOSTNAME_RE" "a name like bg.example.com"
  NAME=$(lower "$NAME")
  ask EMAIL "E-mail address for certificate expiry warnings from Let's Encrypt (empty: none)" "" '^([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+)?$' "an e-mail address, or nothing"
  say ""
  say "Users and admins sign in through your OIDC provider (Authentik: docs/OIDC.md). Create an"
  say "application there with the redirect URL  https://$NAME/api/v1/oidc/callback"
  ask ISSUER "OIDC issuer URL" "" "$URL_RE" "an https URL, e.g. https://auth.example.com/application/o/boundgate/"
  ask CLIENT "OIDC client ID" boundgate "$NAME_RE" "letters, digits, . _ -"
  secret OIDC_SECRET "OIDC client secret (not shown; empty: put it into $DIR/state/control/oidc.secret later)"
  ask GROUP "OIDC group whose members are administrators" admins '^[A-Za-z0-9][A-Za-z0-9 ._-]*$' "letters, digits, space . _ -"
  ask HUB "Name of the hub on this server" hub1 "$NAME_RE" "letters, digits, . _ -"
  say ""
  say "  1  hub: clients connect to this server and reach what the nodes behind it offer"
  say "  2  hub and exit node: clients can also send all their traffic out through this server"
  ask HUB_ROLE "What should the hub be?" 1 '^[12]$' "1 or 2"
  HUB_DNS=; MAXMIND=; MAXMIND_ASKED=
  if [ "$HUB_ROLE" = 2 ]; then
    hub_dns_question
    exit_questions
  fi
  # the globe of the Mesh page draws what the exits carry by destination
  # country; the control plane maps the prefixes they report with its own
  # GeoLite2 database (#40). Asked whatever this hub is: an exit added later
  # needs it as well. aio-full's reverse proxy takes the same key (setup_proxy).
  # Asked only when the release's example can take it: an older one has no
  # geoip block, and a key given then would end the run after all the
  # questions (control_geoip's check below)
  kit all-in-one/control.yaml.example
  if grep -qx '# geoip:' "$GOT" && grep -q '^#   maxmind_license_key_file: /var/lib/boundgate/maxmind.key' "$GOT"; then
    say ""
    say "The Mesh page's globe can show where the exit traffic goes, by country. The control plane maps it"
    say "with MaxMind's free GeoLite2 database, which needs a license key (maxmind.com, GeoLite2)."
    [ -z "$FULL" ] || say "The reverse proxy on this server gates by country with the same key."
    secret MAXMIND "MaxMind license key (not shown; empty: none, or later into $DIR/state/control/maxmind.key)"
    MAXMIND_ASKED=1
  else
    say ""
    say "(The control plane of $REF cannot map exit traffic to countries yet: no MaxMind key is asked.)"
  fi
  # aio-full: the reverse proxy in proxy/ takes the same answer (setup_proxy)
  FULL_MAXMIND=; [ -z "$FULL" ] || FULL_MAXMIND=$MAXMIND

  say ""
  # everything is downloaded and edited first, and written only when the
  # edits took: the examples are the release's, this script may be newer
  # or older than they are
  kit all-in-one/docker-compose.yml; tpm_device < "$GOT" > "$TMPD/compose.yml"
  [ -z "$FULL" ] || { kit all-in-one/docker-compose.full.yml; cp "$GOT" "$TMPD/compose.full.yml"; }
  kit all-in-one/control.yaml.example; sed -e "s/bg\.example\.com/$NAME/g" -e "s|^  email: \"\".*|  email: \"$EMAIL\"|" \
    -e "s|^  issuer: .*|  issuer: $ISSUER|" -e "s|^  client_id: .*|  client_id: $CLIENT|" -e "s|^  group: admins.*|  group: \"$GROUP\"|" "$GOT" | full_control | control_geoip > "$TMPD/control.yaml"
  kit all-in-one/hub.yaml.example; sed -e "s/bg\.example\.com/$NAME/g" -e "s|^name: hub1.*|name: $HUB|" -e "s|^key_kind: softkey.*|key_kind: $TPM|" "$GOT" | full_hub | hub_exit | hub_exit_block | daemon_channel > "$TMPD/hub.yaml"
  kit all-in-one/mux.yaml.example; sed -e "s/bg\.example\.com/$NAME/g" "$GOT" | full_mux > "$TMPD/mux.yaml"
  [ -z "$FULL" ] || full_check "$TMPD"
  [ "$HUB_ROLE" != 2 ] || exit_check "$TMPD"
  [ -z "$MAXMIND" ] || { grep -qx "geoip:" "$TMPD/control.yaml" && grep -q "^  maxmind_license_key_file: /var/lib/boundgate/maxmind.key" "$TMPD/control.yaml"; } \
    || die "the examples of $REF have no geoip block to switch on (control.yaml); nothing was written. Leave the MaxMind key empty and add it by hand (docs/MESH.md)"
  grep -qx "update: {channel: $CHANNEL} .*" "$TMPD/hub.yaml" && [ "$(grep -c '^update:' "$TMPD/hub.yaml")" = 1 ] \
    || die "the examples of $REF have an update block of their own (hub.yaml); nothing was written"
  write_new docker-compose.yml < "$TMPD/compose.yml"
  write_new control.yaml < "$TMPD/control.yaml"
  write_new hub.yaml < "$TMPD/hub.yaml"
  # a hub.yaml kept from before has the roles it had
  if [ "$HUB_ROLE" = 2 ] && ! has_role hub.yaml exit-node; then
    say "   note: the kept hub.yaml asks for no exit-node: add role, prefix and the exit: block by hand (docs/DEPLOY.md, The hub; docs/EXITS.md)"
    HUB_ROLE=1
  fi
  write_new mux.yaml < "$TMPD/mux.yaml"
  (umask 077; mkdir -p state/control state/hub state/certs); mkdir -p logs/control logs/hub
  if [ -n "$OIDC_SECRET" ]; then (umask 077; printf '%s\n' "$OIDC_SECRET" | write_new state/control/oidc.secret); fi
  OIDC_SECRET=
  if [ -n "$MAXMIND" ]; then
    if [ -d state/control ] && [ ! -w state/control ]; then
      # a later run that is not root: the directory is the control plane's
      say "   note: state/control is not writable here: put the MaxMind key into $DIR/state/control/maxmind.key"
      say "         yourself (one line, chmod 600, owner $CONTROL_UID)"
    else
      (umask 077; printf "%s\n" "$MAXMIND" | write_new state/control/maxmind.key)
      # a later run: the directory is the control plane's already and is not
      # handed over again, the new file has to be (the first run's is, below)
      if [ "$(ls -nd state/control | awk '{print $3}')" = "$CONTROL_UID" ]; then own "$CONTROL_UID" state/control/maxmind.key; fi
    fi
    grep -q "^  maxmind_license_key_file: " control.yaml || {
      say "   note: the kept control.yaml has no geoip block: add these two lines to it (docs/MESH.md)"
      say "         geoip:"
      say "           maxmind_license_key_file: /var/lib/boundgate/maxmind.key"
    }
  fi
  MAXMIND=
  # port 443 is shared by control plane and hub through the mux (other layouts: docs/DEPLOY.md)
  touch .env; grep -q '^COMPOSE_PROFILES=' .env || echo 'COMPOSE_PROFILES=mux' >> .env
  if [ -n "$FULL" ]; then
    # the hub in a network of its own (the file says why)
    write_new docker-compose.full.yml < "$TMPD/compose.full.yml"
    if ! grep -q '^COMPOSE_FILE=' .env; then
      echo "COMPOSE_FILE=docker-compose.yml:docker-compose.full.yml" >> .env
      say "   added   COMPOSE_FILE to .env"
    fi
  fi
}

# hub_dns_question: the resolvers a hub that is an exit offers (HUB_DNS,
# empty for none).
# An iPhone with the default route in the tunnel takes its resolvers from
# the tunnel only (docs/IOS.md); the hub forwards them like any other
# traffic out of its exit
hub_dns_question() {
  say ""
  say "DNS resolvers the hub offers its clients. The apps (iOS, Android) resolve through them, and so"
  say "does every Linux node with resolver: hub (setup.sh's default for a node) while its overlay is up."
  say "The ones this server uses are the default, if it has any the hub can forward to."
  while :; do
    ask HUB_DNS "Resolvers, separated by commas (none: no resolvers)" "$(host_resolvers)" "$DNS_RE" "IPv4 addresses like 185.12.64.1, 185.12.64.2, or none"
    [ "$HUB_DNS" = none ] && { HUB_DNS=; break; }
    HUB_DNS=$(printf '%s' "$HUB_DNS" | tr ',' ' ' | awk '{$1=$1; gsub(/ /, ", "); print}')
    # a resolver on the hub's own host is not one the hub forwards to
    printf '%s\n' "$HUB_DNS" | tr -d ' ' | tr ',' '\n' | grep -Eq '^(127|0)\.' || break
    say "   not a loopback address or 0.x: the clients' queries go out of the hub's exit"
  done
}

# exit_questions: how a hub that is an exit serves as one of several (the
# exit: block of hub.yaml or node.yaml, docs/EXITS.md). The defaults are
# what the hub takes without the block
exit_questions() {
  if [ -z "$EXIT_KNOWN" ]; then
    say "   (the hubs of $REF know no exit: block: no exit settings are asked, the hub takes the defaults of one exit)"
    return 0
  fi
  say ""
  say "Clients choose between several exit nodes by these (docs/EXITS.md); with a single exit the defaults do."
  ask EXIT_PRIORITY "Exit priority: the failover order, lowest first" 0 '^(0|[1-9][0-9]{0,3})$' "a number: 0, 1, 2, ..."
  ask EXIT_CAPACITY "This server's uplink in Mbit/s, in and out together" 1000 '^[1-9][0-9]{0,5}$' "a number of megabits like 1000"
  ask EXIT_MODE "failover (one exit at a time) or balance (flows spread over the exits); the same on every exit" failover '^(failover|balance)$' "failover or balance"
}
# exit_block: the exit: block of a hub that is an exit (exit_questions)
exit_block() {
  [ -n "$EXIT_KNOWN" ] || return 0   # a release before v0.3.0 (choose_channel)
  printf '%-35s# %s\n' 'exit:' 'one of several exits: clients choose by these (docs/EXITS.md)' \
    "  priority: $EXIT_PRIORITY" 'failover order, lowest first; the other exits name theirs' \
    "  capacity_mbps: $EXIT_CAPACITY" 'the uplink, in and out together' \
    "  mode: $EXIT_MODE" 'failover or balance, the same on every exit'
}
# hub_exit_block: hub.yaml with the exit: block when the hub is an exit
hub_exit_block() {
  cat
  [ "$HUB_ROLE" != 2 ] || exit_block
}

# daemon_channel: the channel for the daemon's own update check, which
# otherwise asks beta whatever update.env says (comment 1127 to #44)
daemon_channel() {
  cat
  printf '%s\n' "update: {channel: $CHANNEL}       # the daemon's own update check follows this channel (update.env: BOUNDGATE_CHANNEL)"
}

# hub_exit: the hub asks for the role exit-node and the default route, and
# offers HUB_DNS (setup_control); unchanged for a hub alone
hub_exit() {
  if [ "$HUB_ROLE" != 2 ]; then cat; return; fi
  awk -v dns="$HUB_DNS" '
    skip { skip = 0; if ($0 ~ /^#   - \{prefix:/) next }
    /^roles: \[hub\]/ { print "roles: [hub, exit-node]            # requested; granted at approval. exit-node: clients may send all their traffic out through this server"; next }
    /^# prefixes:$/ { print "prefixes:"; print "  - {prefix: 0.0.0.0/0, mode: snat}  # the exit: what clients send out leaves with this server'"'"'s address"; skip = 1; next }
    /^# dns: \[/ && dns != "" { print "dns: [" dns "]"; next }
    { print }'
}
# exit_check DIR: the exit edits are in DIR/hub.yaml, or nothing is written
# (a hub signed without the role would have to be signed again)
exit_check() {
  grep -q '^roles: \[hub, exit-node\] ' "$1/hub.yaml" && grep -q '^  - {prefix: 0.0.0.0/0, mode: snat} ' "$1/hub.yaml" \
    && { [ -z "$HUB_DNS" ] || grep -qxF "dns: [$HUB_DNS]" "$1/hub.yaml"; } \
    && [ "$(grep -c '^exit:' "$1/hub.yaml")" = "$([ -n "$EXIT_KNOWN" ] && echo 1 || echo 0)" ] \
    || die "the examples of $REF do not take the exit node edits (hub.yaml); nothing was written. Choose 1 and add the role by hand (docs/DEPLOY.md)"
}
# host_resolvers: the IPv4 resolvers this server uses, comma-separated:
# systemd-resolved's when /etc/resolv.conf names its stub only (a DNS over
# TLS server without its #name), not loopback, nor 100.64.0.0/10, where
# another VPN's resolver lives (Tailscale's 100.100.100.100)
# (BOUNDGATE_RESOLV_CONF: the stand-in of setup_test.sh)
host_resolvers() {
  { if command -v resolvectl >/dev/null 2>&1; then resolvectl dns 2>/dev/null | sed 's/^[^:]*://'; fi
    sed -n 's/^nameserver[[:space:]]*//p' "${BOUNDGATE_RESOLV_CONF:-/etc/resolv.conf}" 2>/dev/null; } \
    | tr ' \t' '\n\n' | sed 's/#.*//' | grep -E "^$IP4_RE\$" | grep -Ev '^(127|0)\.|^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.' \
    | awk '!seen[$0]++' | head -3 | awk '{ printf "%s%s", (NR > 1 ? ", " : ""), $0 }'
}

# aio-full: the hub listens in its own network at 172.31.254.2 and trusts its
# gateway, where the mux and nginx arrive from (docker-compose.full.yml)
full_hub() {
  if [ -z "$FULL" ]; then cat; return; fi
  # the control plane on the host, at the gateway: an answer to the public
  # address would come back from the gateway (the mux answers from any
  # address), and behind a NAT the public address is not the host's
  sed -e 's|^listen: "127.0.0.1:8444" .*|listen: ":8444"                  # in its own network (docker-compose.full.yml), behind the mux (UDP) and nginx (TCP)|' \
    -e 's|^  trusted: \[127.0.0.1\]|  trusted: [172.31.254.1]          # its network'"'"'s gateway: the mux and nginx on the host arrive from it|' \
    -e 's|^  addr: [^ ]*:443$|  addr: 172.31.254.1:443          # the host from the hub'"'"'s network: mux (UDP), nginx (TCP); the name checked is server_name|'
}
# full_check DIR: the aio-full edits are all in the files DIR holds, or
# nothing is written. A missing one would leave the mux on TCP 443 (nginx
# cannot start) or the hub where the mux does not reach it
full_check() {
  bad=
  grep -q '^listen: ":8444"' "$1/hub.yaml" && grep -q '^  trusted: \[172.31.254.1\]' "$1/hub.yaml" && grep -q '^  addr: 172.31.254.1:443 ' "$1/hub.yaml" || bad="$bad hub.yaml"
  grep -q '^no_tcp: true' "$1/mux.yaml" && [ "$(grep -c '^    [ut][dc]p: 172.31.254.2:8444' "$1/mux.yaml")" = 2 ] && ! grep -q '127\.0\.0\.1:8444' "$1/mux.yaml" || bad="$bad mux.yaml"
  sed -n '/^proxy:$/,$p' "$1/control.yaml" | grep -q '^  enabled: true$' || bad="$bad control.yaml"
  [ -z "$bad" ] || die "the examples of $REF do not take the aio-full edits ($bad); nothing was written. Use a release that has aio-full (BOUNDGATE_REF), or aio-basic"
}
# aio-full: the mux serves UDP only (nginx owns TCP 443) and finds the hub at
# its own address; the control plane stays on loopback
full_mux() {
  if [ -z "$FULL" ]; then cat; return; fi
  printf '# aio-full: UDP 443 only; nginx of the reverse proxy (proxy/) owns TCP 443 and\n# passes these names through. The hub is in its own network (docker-compose.full.yml).\n'
  sed -e 's|127\.0\.0\.1:8444|172.31.254.2:8444|g' \
    -e 's|^# no_tcp: true$|no_tcp: true                         # aio-full: TCP 443 is nginx'"'"'s, which passes these names through (proxy/reverse-proxy.yaml)|'
}
# aio-full: the control plane serves the reverse proxy's admin pages and the
# role reverse-proxy
full_control() {
  if [ -z "$FULL" ]; then cat; return; fi
  sed -e 's|^# proxy:$|proxy:|' -e 's|^#   enabled: true$|  enabled: true|' -e 's|^#   crs_updates: |  crs_updates: |'
}
# control_geoip: the geoip block switched on when a MaxMind key was given;
# the key goes into state/control/maxmind.key (the control plane's
# /var/lib/boundgate/maxmind.key)
control_geoip() {
  if [ -z "$MAXMIND" ]; then cat; return; fi
  sed -e 's|^# geoip:$|geoip:|' -e 's|^#   maxmind_license_key_file: \(/var/lib/boundgate/maxmind.key\)\(.*\)$|  maxmind_license_key_file: \1\2|'
}

setup_node() {
  say ""
  if [ -n "$FULL" ]; then
    # aio-full: the reverse proxy's node, an endpoint of the control plane
    # set up above
    ask NODE "Name of the reverse proxy's node, as admins will see it" "$(hostname 2>/dev/null | cut -d. -f1)-proxy" "$NAME_RE" "letters, digits, . _ -"
    ROLE=4
    # control plane and hub on this very host, not through its public
    # address (behind a NAT that is not the host's); the names checked are
    # server_name and the hub's pinned identity
    CONTROL_ADDR=127.0.0.1:443
  else
    ask NODE "Name of this node, as admins will see it" "$(hostname 2>/dev/null | cut -d. -f1)" "$NAME_RE" "letters, digits, . _ -"
    ask NAME "DNS name of the control plane" "" "$HOSTNAME_RE" "a name like bg.example.com"
    NAME=$(lower "$NAME")
    say ""
    say "  1  subnet router: a network behind this machine becomes reachable through the overlay"
    say "  2  exit node: clients can send all their traffic out through this machine"
    say "  3  hub: clients connect to this machine (it needs UDP and TCP 443 of a public address)"
    say "  4  workload endpoint: this machine only needs to be reachable itself"
    ask ROLE "What is this node?" 1 '^[1-4]$' "1 to 4"
  fi
  EXTRA=
  case "$ROLE" in
    1) ask PREFIX "Network to make reachable (CIDR)" "" "$CIDR_RE" "like 192.168.10.0/24"
       say "   snat: connections appear to come from this machine, the network needs no route back"
       say "   routed: clients keep their overlay address; the network must route the overlay pool to this machine"
       ask MODE "snat or routed" snat '^(snat|routed)$' "snat or routed"
       EXTRA="roles: [subnet-router]
prefixes:
  - {prefix: $PREFIX, mode: $MODE}" ;;
    2) EXTRA="roles: [exit-node]
prefixes:
  - {prefix: 0.0.0.0/0, mode: snat}"
       # clients hold tunnels to hubs only: they reach this exit through
       # their hub, and only while no hub is an exit (docs/EXITS.md)
       say "   note: clients reach an exit that is no hub through their hub, and only while no hub is an exit;"
       say "   a hub that is an exit too (3, then y) is one of several exits the clients choose from (docs/EXITS.md)" ;;
    3) ask PUBLIC "Public DNS name or address of this machine, as clients reach it" "" '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$' "a name or an IPv4 address"
       ask HUB_EXIT "Should the hub be an exit node too, so that clients can send all their traffic out through it? (y/n)" n '^[YyNn]$' "y or n"
       case "$HUB_EXIT" in
         [Yy]) HUB_ROLE=2
               hub_dns_question
               exit_questions
               EXTRA="roles: [hub, exit-node]
prefixes:
  - {prefix: 0.0.0.0/0, mode: snat}
listen: \":443\"
public_addr: \"$PUBLIC:443\"${HUB_DNS:+
dns: [$HUB_DNS]  # what clients resolve with while this hub is their primary}
$(exit_block)" ;;
         *) EXTRA="roles: [hub]
listen: \":443\"
public_addr: \"$PUBLIC:443\"" ;;
       esac ;;
    4) EXTRA="roles: [endpoint]" ;;
  esac
  [ -z "$FULL" ] || EXTRA="$EXTRA
hub_addrs: {$HUB: \"127.0.0.1:443\"}   # the hub of this host, through the mux and nginx here"
  # Which of the networks the hubs advertise this machine routes. A server
  # that takes an exit node's 0.0.0.0/0 loses its own internet, its other
  # VPNs and everything outside the overlay, and a subnet router must not
  # take a route for the network it announces itself (docs/PROFILES.md).
  # 1 takes only the LANs a hub advertises, never the private part of an
  # exit node's 0.0.0.0/0, so Docker on this host keeps its address pools;
  # with an exit node, private addresses no hub advertises stay local on 1
  # and 3 alike (#53).
  say ""
  if [ -n "$FULL" ]; then
    # the control plane's own host gives its default route to no exit node
    say "  1  only the LANs the hubs advertise (private ranges, nothing of an exit node); this machine keeps its own internet"
    say "  4  only the networks you name"
    ask ROUTING "What should the reverse proxy reach through the overlay?" 1 '^[14]$' "1 or 4"
  else
    say "  1  only the LANs the hubs advertise (private ranges, nothing of an exit node); this machine keeps its own internet"
    say "  2  everything the hubs advertise, an exit node's default route included"
    say "  3  only the internet through an exit node, no LAN and no private range"
    say "  4  only the networks you name"
    ask ROUTING "What should this machine route through the overlay?" 1 '^[1-4]$' "1 to 4"
  fi
  PROFILE=lan-only; PROFILES_DIR=
  case "$ROUTING" in
    2) PROFILE=full
       say "   note: this takes over the machine's default route. A server behind a port forward"
       say "   also needs reply_via_arrival in node.yaml (docs/ARRIVAL.md)"
       networkd_keep_rules ;;
    3) PROFILE=wan-only ;;
    4) PROFILE=site; PROFILES_DIR=/etc/boundgate/profiles
       NETS=
       while :; do
         ask NET "Network to route through the overlay (CIDR; empty when done)" "" "(^\$)|$CIDR_RE" "like 10.20.0.0/16, or nothing to finish"
         [ -n "$NET" ] || break
         NETS="$NETS    - $NET
"
       done
       [ -n "$NETS" ] || die "a profile of your own needs at least one network"
       mkdir -p profiles
       printf 'name: site\nrouting:\n  mode: include\n  networks:\n%s' "$NETS" | write_new profiles/site.yaml ;;
  esac
  profile_mount() { if [ -n "$PROFILES_DIR" ]; then sed 's|^      # - ./profiles:/etc/boundgate/profiles:ro|      - ./profiles:/etc/boundgate/profiles:ro|'; else cat; fi; }

  # Where this machine resolves names while the overlay is up. Through the
  # hub is what the policies need: a hub only learns which address a name
  # stands for when it sees the query, so a node that asks its own network's
  # resolver cannot be matched by name at all (docs/ACL.md). The node
  # redirects the host's DNS queries with nftables; nothing to mount.
  # A reverse proxy (kind 3) keeps the same default: a site's upstream may
  # be a name only the hubs' resolvers know (a host in a LAN behind a hub),
  # and the hub's dynamic lists see the proxy's own connections by name
  # only so. The node gives the host its own resolver back within seconds
  # when the hub's goes silent or away (docs/ACL.md), so the sites keep
  # resolving without the overlay.
  if [ -n "$FULL" ]; then
    # aio-full: the sites must not depend on the overlay. nginx resolves
    # their upstreams with this host's resolver, and so do the control
    # plane and the hub; the redirect would send all of it into the tunnel
    RES=2
  else
    say ""
    say "  1  through the resolvers the hub offers, while the overlay is up (this host's and its containers' queries)"
    say "  2  keep this machine's own resolver"
    ask RES "Where should this machine resolve names?" 1 '^[12]$' "1 or 2"
  fi
  case "$RES" in
    1) RESOLVER=hub ;;
    2) RESOLVER=system
       [ -n "$FULL" ] || say "   note: a dynamic access list cannot match this node by name then, and plain HTTP"
       [ -n "$FULL" ] || say "   reaches the hub as a bare address (docs/ACL.md)" ;;
  esac

  say ""
  kit node/docker-compose.yml; tpm_device < "$GOT" | profile_mount | write_new docker-compose.yml
  write_new node.yaml <<EOF
# Written by setup.sh. Every setting: deploy/prod/node/node.yaml.example, docs/DEPLOY.md
name: $NODE
state_dir: /var/lib/boundgate
key_kind: $TPM
control:
  addr: ${CONTROL_ADDR:-$NAME:443}
  server_name: nodes.$NAME
privsep:                           # the node runs as this user; the key and the host's network stay with a root parent
  user: "65531"                    # (docs/PRIVSEP.md)
# requested here, granted by the admin at approval
$EXTRA
update: {channel: $CHANNEL}        # the daemon's own update check follows this channel (update.env: BOUNDGATE_CHANNEL)
auto_up: true
profile: $PROFILE                  # which of the advertised networks this machine routes: docs/PROFILES.md${PROFILES_DIR:+
profiles_dir: $PROFILES_DIR        # mounted read-only in docker-compose.yml}
resolver: $RESOLVER                # hub: this host's DNS goes to the hub's resolver while the overlay is up (docs/ACL.md); system: keep this machine's resolver
socket: /run/boundgate/node.sock
tun_name: bg0
log_dir: /var/log/boundgate
log_stdout: true
EOF
  (umask 077; mkdir -p state); mkdir -p logs
  # a node.yaml kept from before has the roles and the address it had: the
  # next steps go by what it asks for (as setup_control does for hub.yaml)
  NODE_HUB=; NODE_EXIT=
  if has_role node.yaml hub; then
    NODE_HUB=1
    PUBLIC=$(sed -n 's/^public_addr: *"\{0,1\}\([^" #]*\).*/\1/p' node.yaml | head -1)
    if has_role node.yaml exit-node; then NODE_EXIT=1; fi
  elif [ "$ROLE" = 3 ]; then
    say "   note: the kept node.yaml asks for no hub role: confirm the node with what it asks for, or add role, listen and public_addr by hand (deploy/prod/node/node.yaml.example)"
  fi
  if [ "$HUB_ROLE" = 2 ] && [ -z "$NODE_EXIT" ]; then
    say "   note: the kept node.yaml asks for no exit-node: add role, prefix and the exit: block by hand (docs/EXITS.md)"
  fi
}

# has_role FILE ROLE: whether FILE's roles: list names ROLE, written as a
# flow list (roles: [hub, exit-node]) or a block list (roles: then - hub)
has_role() {
  awk '
    { sub(/\r$/, "") }
    /^roles:/ { s = $0; sub(/^roles:[ \t]*/, "", s); sub(/[ \t]*#.*/, "", s)
      if (s ~ /^\[/) { gsub(/[][ \t"\047]/, "", s); n = split(s, a, ","); for (i = 1; i <= n; i++) if (a[i] != "") print a[i]; exit }
      block = 1; next }
    block && /^[ \t]*(#.*)?$/ { next }
    block && /^[ \t]*-/ { s = $0; sub(/^[ \t]*-[ \t]*/, "", s); sub(/[ \t]*#.*/, "", s); gsub(/["\047]/, "", s); print s; next }
    block { exit }' "$1" | grep -qx "$2"
}

# setup_proxy adds the reverse proxy module to the node of this directory
# (docs/REVERSE-PROXY.md): its compose file, its configuration, its
# directories, and the one line in node.yaml that makes the node serve it.
setup_proxy() {
  say ""
  [ -n "${NAME:-}" ] || NAME=$(sed -n 's/^  server_name: nodes\.//p' node.yaml | head -1)
  ask EMAIL "E-mail address for the Let's Encrypt account (empty: no certificates from ACME)" "${EMAIL:-}" '^([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+)?$' "an e-mail address, or nothing"
  say "The proxy obtains certificates with Cloudflare DNS-01 (a token with Zone:DNS:Edit for the zones) and"
  say "gates by country with MaxMind's GeoLite2 (a license key). Both go into $DIR/secrets, one line each, 0600, owner $MODULE_UID."
  CF_TOKEN=; PROXY_MAXMIND=
  [ -z "$EMAIL" ] || secret CF_TOKEN "Cloudflare API token (not shown; empty: later into $DIR/secrets/cloudflare.token)"
  # aio-full: the key given for the control plane above, asked once
  if [ -n "$FULL" ] && [ -n "$MAXMIND_ASKED" ]; then PROXY_MAXMIND=$FULL_MAXMIND
  else secret PROXY_MAXMIND "MaxMind license key (not shown; the control plane's works too; empty: none, or later into $DIR/secrets/maxmind.key)"; fi
  kit reverse-proxy/docker-compose.reverse-proxy.yml; write_new docker-compose.reverse-proxy.yml < "$GOT"
  # docker compose reads the module's file next to the node's from now on,
  # update.sh too
  touch .env
  if ! grep -q '^COMPOSE_FILE=' .env; then
    echo "COMPOSE_FILE=docker-compose.yml:docker-compose.reverse-proxy.yml" >> .env
    say "   added   COMPOSE_FILE to .env"
  fi
  # the node serves the module: it asks for the role reverse-proxy and makes
  # the module's socket
  if grep -q '^modules:' node.yaml; then
    grep -q '^modules:.*reverse-proxy' node.yaml || say "   note: node.yaml names other modules; add reverse-proxy to its modules: by hand"
  else
    printf '\n# the reverse proxy module beside this node (docker-compose.reverse-proxy.yml, docs/REVERSE-PROXY.md)\nmodules: [reverse-proxy]\n' >> node.yaml
    say "   added   modules: [reverse-proxy] to node.yaml"
  fi
  ACME_BLOCK="  acme:
    email: $EMAIL
    cloudflare_token_file: /etc/boundgate/secrets/cloudflare.token"
  [ -n "$EMAIL" ] || ACME_BLOCK="  acme:
    disabled: true                 # certificates come from the control plane (internal) only"
  PASS_BLOCK=
  [ -z "$FULL" ] || PASS_BLOCK="  # aio-full: this host's control plane and hub behind port 443. From nginx's first
  # start on, before this proxy is enrolled, and in every revision; the admin UI
  # neither changes nor removes it (docs/DEPLOY.md, aio-full). countries: [DE, AT]
  # gates the names by country (only with the GeoLite2 key in secrets/maxmind.key;
  # without it only private addresses would pass)
  passthroughs:
    - name: boundgate
      port: 443
      control: 127.0.0.1:8443      # control.yaml's listen
      hub: 172.31.254.2:8444       # the hub in its own network (../docker-compose.full.yml)
      node_name: nodes.$NAME
      admin_name: $NAME"
  write_new reverse-proxy.yaml <<YAML
# The reverse proxy module beside the node of this directory (docs/REVERSE-PROXY.md).
# Everything about the overlay is node.yaml's.
module:
  socket: /run/boundgate/module/module.sock
state_dir: /var/lib/boundgate-proxy
log_dir: /var/log/boundgate-proxy
log_stdout: true

proxy:
  listen_http: ":80"
$ACME_BLOCK
  geoip:
    maxmind_license_key_file: /etc/boundgate/secrets/maxmind.key
$PASS_BLOCK
YAML
  (umask 077; mkdir -p secrets proxy-state); mkdir -p proxy-logs modules
  # what is not given here is the operator's to put there (next_steps)
  SECRETS_LEFT=
  [ -z "$EMAIL" ] || proxy_secret cloudflare.token "$CF_TOKEN" || SECRETS_LEFT="$DIR/secrets/cloudflare.token"
  proxy_secret maxmind.key "$PROXY_MAXMIND" || SECRETS_LEFT="${SECRETS_LEFT:+$SECRETS_LEFT and }$DIR/secrets/maxmind.key"
  CF_TOKEN=; PROXY_MAXMIND=; FULL_MAXMIND=
}

# proxy_secret NAME VALUE: VALUE as secrets/NAME, one line, 0600, for the
# module's user (an existing file is kept); false when secrets/NAME is not
# there afterwards, so that next_steps names it: VALUE empty and no file
# from before, a run that cannot write there, a link to nothing that
# write_new refused. On a later run the directory is the module's already:
# the new file is handed over on its own. (A run that is not root cannot
# look into the module's directory and names the file all the same.)
proxy_secret() {
  if [ -z "$2" ]; then [ -e "secrets/$1" ]; return; fi
  if [ ! -w secrets ]; then
    say "   note: secrets is not writable here: put it into $DIR/secrets/$1 yourself"
    return 1
  fi
  (umask 077; printf '%s\n' "$2" | write_new "secrets/$1") || return 1
  [ -e "secrets/$1" ] || return 1
  if [ "$(ls -nd secrets | awk '{print $3}')" = "$MODULE_UID" ]; then own "$MODULE_UID" "secrets/$1"; fi
}

next_steps() {
  say ""
  say "Done. What is left:"
  [ -n "$STARTED" ] || say "  * start it:  cd $DIR && docker compose up -d${FULL:+, then cd $DIR/proxy && docker compose up -d}"
  if [ "$KIND" = 1 ]; then
    say "  * DNS: $NAME must point at this server. Firewall: TCP 443 and UDP 443 open."
    say "  * identity provider: redirect URL https://$NAME/api/v1/oidc/callback; administrators in the group \"$GROUP\""
    [ -n "$HAVE_SECRET" ] || say "  * the OIDC client secret: one line in $DIR/state/control/oidc.secret (chmod 600, owner $CONTROL_UID), then docker compose restart control"
    # read on the host: the control image has no cat, nor any other program (#22)
    say "  * open https://$NAME, sign in, and register the first admin passkey with the token that"
    say "    sudo cat $DIR/state/control/bootstrap.token   prints (the file is the control plane's, user $CONTROL_UID)"
    say "  * Admins > Admin signing keys: add your signing key (a FIDO2 SSH key) and run the command the page shows;"
    say "    Settings > Overlay network: choose the pool before the first node. Then enroll the hub:"
    say "      cd $DIR && docker compose exec hub boundgatectl enroll"
    say "    compare the fingerprint it prints with the admin UI, confirm the hub there with its public address"
    say "    $NAME:443 (what clients dial: without it they find no hub) and sign it."
    if [ "$HUB_ROLE" = 2 ]; then
      say "    The hub asks for exit-node with the prefix 0.0.0.0/0: grant the role and the prefix when you confirm it."
      [ -z "$HUB_DNS" ] || say "    It offers its clients the resolvers $HUB_DNS (dns in hub.yaml, not part of the approval)."
      say "    A client sends everything out through it with the profile full (docs/PROFILES.md)."
    fi
    say "  * back up $DIR/state/control (database and the key every node pins)."
    if [ -n "$FULL" ]; then
      P=$DIR/proxy
      say "  * the reverse proxy in $P: nginx owns TCP 443 and passes $NAME, nodes.$NAME and the hub"
      say "    through (proxy/reverse-proxy.yaml, passthroughs); the mux serves UDP 443 only. Enroll its node:"
      say "      cd $P && docker compose exec node boundgatectl enroll"
      say "    and confirm it in the admin UI with its roles, reverse-proxy among them, and sign it."
      [ -z "$SECRETS_LEFT" ] || say "  * secrets: $SECRETS_LEFT, one line per file (chmod 600, owner $MODULE_UID)"
      say "  * sites: Reverse Proxy in the admin UI. They keep being served when control plane, hub or mux stop."
      say "  * status:  cd $P && docker compose exec node boundgatectl status   logs: docker compose logs reverse-proxy"
      say "  * firewall: TCP 80 as well; back up $P/state and $P/proxy-state too."
      if [ "$UPD" = 1 ]; then say "  * updates: cd $P && ./update.sh   (the reverse proxy is a kit of its own)"
      else say "  * updates: cd $P && docker compose pull && docker compose up -d"; fi
    fi
  elif [ "$KIND" = 3 ]; then
    if [ -z "$ADD_TO_NODE" ]; then
      say "  * enroll the node:  cd $DIR && docker compose exec node boundgatectl enroll"
      say "    compare the fingerprint with the admin UI of https://$NAME, confirm the node with its roles, reverse-proxy among them, and sign it."
      [ -z "$NEW_IDENTITY" ] || say "    this node gave up its old identity: revoke the old node in the admin UI."
    else
      say "  * the node asks for the role reverse-proxy now: in the admin UI of https://$NAME confirm and sign it again"
      say "    with reverse-proxy among its roles. Until then the proxy serves its last configuration, if it has one."
    fi
    say "  * the control plane: proxy: {enabled: true} in its control.yaml, or it refuses the role (docs/REVERSE-PROXY.md)"
    [ -z "$SECRETS_LEFT" ] || say "  * secrets: $SECRETS_LEFT, one line per file (chmod 600, owner $MODULE_UID)"
    say "  * sites: Reverse Proxy in the admin UI; an nginx-waf hosts.toml goes in with Settings > Import, dry run first"
    say "  * status:  docker compose exec node boundgatectl status   (the proxy's revision, nginx, certificates under extra)"
    say "    logs:    docker compose logs reverse-proxy"
    say "  * firewall: TCP 80 and the sites' ports (443, 8443, ...) open; back up $DIR/state (the node's identity)"
    say "    and $DIR/proxy-state (ACME account and keys)."
  else
    say "  * enroll:  cd $DIR && docker compose exec node boundgatectl enroll"
    say "    compare the fingerprint with the admin UI of https://$NAME, confirm the node with its role and sign it."
    if [ -n "$NODE_HUB" ]; then
      say "    Confirm the hub with its public address ${PUBLIC:-(what public_addr in node.yaml should name)} (what clients dial: without it they find no hub)."
      [ -z "$NODE_EXIT" ] || say "    It asks for exit-node with the prefix 0.0.0.0/0: grant the role and the prefix when you confirm it."
    fi
    [ -z "$NEW_IDENTITY" ] || say "    this node gave up its old identity: revoke the old node in the admin UI."
    say "  * status:  docker compose exec node boundgatectl status"
    say "  * routing: profile $PROFILE; see it with   docker compose exec node boundgatectl status   (routes, not routed)"
    [ -z "$PROFILES_DIR" ] || say "    the profile is $DIR/profiles/site.yaml; change it and run: docker compose exec node boundgatectl up -profile site"
    say "  * back up $DIR/state: it is this node's identity."
  fi
  if [ "$UPD" = 1 ]; then say "  * updates: cd $DIR && ./update.sh   (check: ./update.sh check)"
  else say "  * updates: cd $DIR && docker compose pull && docker compose up -d"; fi
  say "  * everything else: https://github.com/$REPO/blob/$REF/docs/DEPLOY.md"
}

# the last line: a download that broke off halfway runs nothing
main "$@"
