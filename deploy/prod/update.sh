#!/bin/sh
# Unattended updates for a BoundGate host (the kits in this directory, or plain
# binaries). Meant for cron:
#
#   17 3 * * *  /opt/boundgate/update.sh -q            # in the kit directory
#
#   update.sh [-q] [check|apply|pin]  default: apply; -q: silent unless something
#                                     was updated or went wrong. pin (compose):
#                                     verify, pull and write .env, but start
#                                     nothing: what setup.sh does first
#
# What it does: follows a release channel (docs/RELEASES.md), beta or stable,
# on GitHub (anonymously) or through the release API of a Gitea instance. A
# channel is a pointer, <channel>.json in the release channel-<channel>, signed
# by a release key when the channel moved (ssh-keygen -Y verify, namespace
# boundgate-channel, never a release's); it names a release and the SHA-256 of
# its manifest. That manifest must have exactly that SHA-256 and its own
# signature (namespace boundgate-release); anything else is refused. Then, only
# if that release is newer than what runs here:
#   MODE=compose (default)  pulls the image BY THE DIGEST the signed manifest
#       names - not a tag somebody could move -, writes BOUNDGATE_IMAGE (and
#       BOUNDGATE_CONTROL_IMAGE where the compose file runs the control image,
#       BOUNDGATE_PROXY_IMAGE where the reverse proxy module runs beside) and
#       BOUNDGATE_RELEASE to .env, `docker compose up -d`, and goes back to the
#       previous images if the containers do not stay up.
#   MODE=binaries  downloads boundgate-<v>-linux-<arch>.tar.gz, checks size and
#       SHA-256 against the manifest, installs into INSTALL_DIR and runs
#       RESTART_CMD.
# The server is trusted with nothing but being reachable.
#
# The kit follows the release as well: a manifest that names this script and
# release_keys (kind kit) brings them along, and a run replaces the files next
# to it where they differ, then starts again as the new script. Only from a
# release that is not older than what runs here, and only after the manifest
# verified against the keys this run started with: a new key list arrives
# signed by the old one, as it does for the apps (R91). BOUNDGATE_KIT_UPDATE=0
# keeps the kit as it is; so does RELEASE_KEYS pointing elsewhere.
#
# Settings: environment, or a file update.env next to the compose file:
#   BOUNDGATE_CHANNEL            beta or stable      (beta)
#   BOUNDGATE_UPDATE_SOURCE      github or gitea     (github; gitea if only a URL is set)
#   BOUNDGATE_UPDATE_URL         the Gitea instance  (github: https://github.com)
#   BOUNDGATE_UPDATE_REPO        owner/name          (swiftbird07/BoundGate-VPN)
#   BOUNDGATE_UPDATE_TOKEN_FILE  gitea: read token, if the instance wants a login
#   BOUNDGATE_IMAGE_REPO         pull the image from this repository instead of the one
#                                the manifest names (a mirror, your own registry); the
#                                digest is the signed one either way
#   BOUNDGATE_CONTROL_IMAGE_REPO the same for the control image, BOUNDGATE_PROXY_IMAGE_REPO
#                                for the reverse proxy image
#   BOUNDGATE_MIN_RELEASE       the oldest release a host with nothing recorded yet may
#                                start with (setup.sh writes the version it set up); never
#                                lower than the channel's floor below
#   RELEASE_KEYS                 public keys         (release_keys next to this script)
#   COMPOSE_DIR                  the kit directory   (the current directory)
#   MODE, INSTALL_DIR (/usr/local/bin), RESTART_CMD (systemctl restart boundgate-node)
# Needs curl, jq, ssh-keygen; docker for MODE=compose. Exit: 0 done or nothing
# to do, 1 failed (cron mails the output).
set -eu
# The oldest release this kit accepts where nothing is recorded yet (a fresh
# install), one per channel: otherwise a server shown an old signed pointer
# would start on its release, with whatever that release had to fix.
# release.sh refuses to tag while the floor of the line it releases is older
# than that line's last release.
KIT_FLOOR=v1.1.0
KIT_FLOOR_STABLE=v0.2.7
ARGS0=$*   # for the restart as a new script: -q and an action, never anything with spaces
QUIET=; [ "${1:-}" != "-q" ] || { QUIET=1; shift; }
ACTION=${1:-apply}
HERE=$(cd "$(dirname "$0")" && pwd)
COMPOSE_DIR=${COMPOSE_DIR:-$PWD}
[ ! -f "$COMPOSE_DIR/update.env" ] || . "$COMPOSE_DIR/update.env"
SOURCE=${BOUNDGATE_UPDATE_SOURCE:-}
[ -n "$SOURCE" ] || { SOURCE=github; [ -z "${BOUNDGATE_UPDATE_URL:-}" ] || SOURCE=gitea; } # a URL alone meant Gitea before there was GitHub
case "$SOURCE" in
  github) URL=${BOUNDGATE_UPDATE_URL:-https://github.com} ;;
  gitea) URL=${BOUNDGATE_UPDATE_URL:-}; [ -n "$URL" ] || { echo "update: source gitea needs BOUNDGATE_UPDATE_URL" >&2; exit 1; } ;;
  *) echo "update: BOUNDGATE_UPDATE_SOURCE must be github or gitea" >&2; exit 1 ;;
esac
URL=${URL%/}
REPO=${BOUNDGATE_UPDATE_REPO:-swiftbird07/BoundGate-VPN}
CHANNEL=${BOUNDGATE_CHANNEL:-beta}
case "$CHANNEL" in beta|stable) ;; *) echo "update: BOUNDGATE_CHANNEL must be beta or stable, not $CHANNEL" >&2; exit 1 ;; esac
TOKEN_FILE=${BOUNDGATE_UPDATE_TOKEN_FILE:-}
RELEASE_KEYS=${RELEASE_KEYS:-$HERE/release_keys}
MODE=${MODE:-compose}
INSTALL_DIR=${INSTALL_DIR:-/usr/local/bin}
RESTART_CMD=${RESTART_CMD:-systemctl restart boundgate-node}
DOCKER=${DOCKER:-docker}

say() { [ -n "$QUIET" ] || echo "$*"; }
die() { echo "update: $*" >&2; exit 1; }
# the daemons' own update check reads its channel from their configuration,
# not from here: a stable host whose node.yaml or hub.yaml names none asks
# whatever its network prescribes, or beta (setup.sh writes the line since
# v0.4.0, v0.2.8 on stable)
# On stderr, also with -q: cron mails it. Once a run, not again after the
# kit's own restart.
if [ "$CHANNEL" = stable ] && [ -z "${BOUNDGATE_KIT_RESTARTED:-}" ]; then
  for f in "$COMPOSE_DIR/node.yaml" "$COMPOSE_DIR/hub.yaml"; do
    if [ -f "$f" ] && ! grep -Eq '^update:.*channel: *["'"'"']?stable|^  channel: *["'"'"']?stable' "$f"; then
      echo "update: note: $(basename "$f") has no update: {channel: stable}, so its daemon looks for updates on the channel its network prescribes, or else on beta. Add the line (docs/DEPLOY.md, \"An install from before v0.4.0\")" >&2
    fi
  done
fi
for t in curl jq ssh-keygen; do command -v $t >/dev/null 2>&1 || die "$t is needed"; done
# https, or plain http to this machine only (tests, a tunnel): the host exactly
# localhost, 127.0.0.1 or [::1], a numeric port, a plain path - not
# localhost.example.net, nor localhost:1@example.net
case "$URL" in
  https://*) ;;
  *) printf '%s\n' "$URL" | grep -Eq '^http://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?(/[A-Za-z0-9._~/%-]*)?$' || die "BOUNDGATE_UPDATE_URL must be https" ;;
esac
case "$ACTION" in check|apply|pin) ;; *) die "usage: update.sh [-q] [check|apply|pin]" ;; esac
[ "$ACTION" != pin ] || [ "$MODE" = compose ] || die "pin is for MODE=compose"

WORK=$(mktemp -d); LOCK="$COMPOSE_DIR/.update.lock"
mkdir "$LOCK" 2>/dev/null || die "another update is running ($LOCK)"
trap 'rm -rf "$WORK" "$LOCK"' EXIT INT TERM

# the token goes to the configured Gitea instance only, never to where an asset
# link points, and never to GitHub, which is read anonymously. It stays off
# curl's command line, which every process list and EDR agent on the host
# sees (A8 of the review of 2026-11-14): curl reads it from a file in WORK,
# which only this user can read.
if [ "$SOURCE" = gitea ] && [ -n "$TOKEN_FILE" ]; then
  [ -r "$TOKEN_FILE" ] || die "cannot read BOUNDGATE_UPDATE_TOKEN_FILE $TOKEN_FILE"
  (umask 077; printf 'header = "Authorization: token %s"\n' "$(tr -d '\r\n' < "$TOKEN_FILE")" > "$WORK/auth")
fi
fetch() { # fetch URL FILE
  case "$SOURCE $1" in
    "gitea $URL"/*) if [ -n "$TOKEN_FILE" ]; then
        curl -fsSL --proto '=https,http' --max-time 300 -K "$WORK/auth" -o "$2" "$1"; return
      fi ;;
  esac
  curl -fsSL --proto '=https,http' --max-time 300 -o "$2" "$1"
}
VPAT='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
HEX64='^[0-9a-f]{64}$'
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else openssl dgst -sha256 -r "$1" | cut -d' ' -f1; fi; }

# -- the one place where trust comes from
[ -s "$RELEASE_KEYS" ] || die "no release keys at $RELEASE_KEYS"
grep -v '^[[:space:]]*#' "$RELEASE_KEYS" | grep . | sed 's/^/boundgate-release /' > "$WORK/allowed"
[ -s "$WORK/allowed" ] || die "$RELEASE_KEYS names no key"
verify() { # verify NAMESPACE FILE: FILE.sig is an SSHSIG of a release key in NAMESPACE
  ssh-keygen -Y verify -f "$WORK/allowed" -I boundgate-release -n "$1" -s "$2.sig" < "$2" >/dev/null 2>&1
}

# release TAG: makes asset_url name the files of that release.
# GitHub: the website, not the API: no token, no rate limit; the files are at
# <repo>/releases/download/<tag>/<name>. Gitea: the release API by tag.
release() {
  TAG=$1
  if [ "$SOURCE" = github ]; then
    asset_url() { echo "$URL/$REPO/releases/download/$TAG/$1"; }
    return 0
  fi
  rm -f "$WORK/release.json"
  fetch "$URL/api/v1/repos/$REPO/releases/tags/$TAG" "$WORK/release.json" || return 1
  jq -e --arg t "$TAG" '.tag_name == $t and (.draft | not)' "$WORK/release.json" >/dev/null || return 1
  asset_url() { jq -r --arg n "$1" '.assets[]? | select(.name == $n) | .browser_download_url' "$WORK/release.json" | head -1; }
}

# -- the channel: a pointer signed when it moved (namespace boundgate-channel,
# never a release's), naming a release and its manifest's SHA-256
release "channel-$CHANNEL" || die "cannot read channel $CHANNEL from $URL/$REPO (not published there yet, or the instance wants a login: BOUNDGATE_UPDATE_TOKEN_FILE)"
P="$WORK/$CHANNEL.json"
u=$(asset_url "$CHANNEL.json"); us=$(asset_url "$CHANNEL.json.sig")
[ -n "$u" ] && [ -n "$us" ] && fetch "$u" "$P" && fetch "$us" "$P.sig" || die "channel $CHANNEL has no signed pointer"
verify boundgate-channel "$P" || die "the pointer of channel $CHANNEL is not signed by a release key: refusing"
jq -e --arg c "$CHANNEL" '(keys - ["channel","created","manifest_sha256","type","version"] == []) and .type == "boundgate-channel" and .channel == $c' "$P" >/dev/null \
  || die "the signed pointer is not one of channel $CHANNEL: refusing"
PVERSION=$(jq -r .version "$P"); PSUM=$(jq -r .manifest_sha256 "$P")
echo "$PVERSION" | grep -Eq "$VPAT" && echo "$PSUM" | grep -Eq "$HEX64" || die "the pointer of channel $CHANNEL names no usable release"

# -- the release it names
release "$PVERSION" || die "channel $CHANNEL points to $PVERSION, which $URL/$REPO does not offer"
M="$WORK/manifest.json"
MURL=$(asset_url manifest.json); SURL=$(asset_url manifest.json.sig)
[ -n "$MURL" ] && [ -n "$SURL" ] && fetch "$MURL" "$M" && fetch "$SURL" "$M.sig" || die "release $TAG has no signed manifest"
[ "$(sha256 "$M")" = "$PSUM" ] || die "the manifest of $TAG is not the one channel $CHANNEL names: refusing"
verify boundgate-release "$M" || die "the manifest of $TAG is not signed by a release key: refusing"
VERSION=$(jq -r 'select(.type == "boundgate-release") | .version // empty' "$M")
echo "$VERSION" | grep -Eq "$VPAT" || die "the signed manifest has no usable version"
[ "$VERSION" = "$TAG" ] || die "release $TAG carries the signed manifest of $VERSION: refusing"

newer() { # newer CURRENT CANDIDATE: is CANDIDATE a later version than CURRENT?
  a=${1#v}; b=${2#v}
  for i in 1 2 3; do
    x=$(echo "$a" | cut -d. -f$i); y=$(echo "$b" | cut -d. -f$i)
    case "$x$y" in *[!0-9]*|'') return 1 ;; esac
    [ "$y" -gt "$x" ] && return 0; [ "$y" -lt "$x" ] && return 1
  done
  return 1
}
ENVFILE="$COMPOSE_DIR/.env"
current() { [ -f "$1" ] && sed -n 's/^BOUNDGATE_RELEASE=//p' "$1" | tail -1 || true; }
if [ "$MODE" = binaries ]; then CUR=$(cat "$INSTALL_DIR/.boundgate-release" 2>/dev/null || true); else CUR=$(current "$ENVFILE"); fi
UPTODATE=
if [ -n "$CUR" ]; then
  if ! newer "$CUR" "$VERSION"; then
    # an older release brings nothing, not even its kit: after a switch from
    # beta to stable the host stays where it is until stable passes it
    if newer "$VERSION" "$CUR"; then say "staying on $CUR: channel $CHANNEL is on the older $VERSION"; exit 0; fi
    UPTODATE=1
  fi
else
  # nothing recorded: a fresh install starts no older than this kit
  FLOOR=$KIT_FLOOR; [ "$CHANNEL" != stable ] || FLOOR=$KIT_FLOOR_STABLE
  if [ -n "${BOUNDGATE_MIN_RELEASE:-}" ]; then
    echo "$BOUNDGATE_MIN_RELEASE" | grep -Eq "$VPAT" || die "BOUNDGATE_MIN_RELEASE must be vMAJOR.MINOR.PATCH, got $BOUNDGATE_MIN_RELEASE"
    if newer "$FLOOR" "$BOUNDGATE_MIN_RELEASE"; then FLOOR=$BOUNDGATE_MIN_RELEASE; fi
  fi
  if newer "$VERSION" "$FLOOR"; then
    die "channel $CHANNEL offers $VERSION, older than $FLOOR, which this kit starts $CHANNEL with at least: refusing (an old pointer offered as the current one is a rollback)"
  fi
fi

# -- the kit: release_keys and this script as the verified manifest names them
filesum() { # size and SHA-256 of a file, as the manifest writes them
  [ -f "$1" ] || { echo none; return; }
  if command -v sha256sum >/dev/null 2>&1; then s=$(sha256sum "$1" | cut -d' ' -f1); else s=$(openssl dgst -sha256 -r "$1" | cut -d' ' -f1); fi
  echo "$(wc -c < "$1" | tr -d ' ') $s"
}
kit() {
  [ "$ACTION" != check ] && [ "${BOUNDGATE_KIT_UPDATE:-1}" != 0 ] && [ -z "${BOUNDGATE_KIT_RESTARTED:-}" ] || return 0
  [ "$RELEASE_KEYS" = "$HERE/release_keys" ] || return 0   # keys kept elsewhere are the operator's, and so is the kit
  restart=
  for k in release_keys update.sh; do   # the keys first: the new script verifies with them
    want=$(jq -r --arg n "$k" '[.assets[]? | select(.kind == "kit" and .name == $n)][0] // empty | "\(.size) \(.sha256)"' "$M")
    [ -n "$want" ] || continue   # a release from before the kit was part of it
    [ "$(filesum "$HERE/$k")" != "$want" ] || continue
    u=$(asset_url "$k"); [ -n "$u" ] || die "release $VERSION names $k but does not offer it"
    fetch "$u" "$WORK/kit-$k" || die "cannot download $k of $VERSION"
    [ "$(filesum "$WORK/kit-$k")" = "$want" ] || die "$k of $VERSION does not match the signed manifest: refusing"
    m=644; [ "$k" != update.sh ] || m=755
    [ ! -f "$HERE/$k" ] || cp -p "$HERE/$k" "$HERE/$k.previous"
    install -m $m "$WORK/kit-$k" "$HERE/.$k.new" && mv "$HERE/.$k.new" "$HERE/$k" || { rm -f "$HERE/.$k.new"; die "could not replace $HERE/$k"; }
    echo "kit: $k from $VERSION"
    [ "$k" != update.sh ] || restart=1
  done
  [ -n "$restart" ] || return 0
  # the running shell keeps reading the old file (it was replaced, not changed);
  # the new one does this run again from the start, without the kit step
  rm -rf "$WORK" "$LOCK"; trap - EXIT INT TERM
  BOUNDGATE_KIT_RESTARTED=1 exec "$HERE/update.sh" $ARGS0
}
kit
# pin writes .env even then: setup.sh asks for it after adding the reverse
# proxy module to a node on the latest release, whose BOUNDGATE_PROXY_IMAGE
# is missing until then
if [ -n "$UPTODATE" ] && [ "$ACTION" != pin ]; then say "up to date: $CUR (channel $CHANNEL)"; exit 0; fi

# -- the network's switch (docs/FEATURES.md): a release that requires a
# feature runs only where the admin key list pinned on this host switched it
# on. The pins are the node's admin_trust.json and the control plane's
# control_signer_set.json in the state directories; on a host with several
# (all-in-one: control plane and hub) every one must list it. A host with
# none, or only lists not signed yet, is being set up: its first list gets
# the release's requires.
if [ "$MODE" = binaries ]; then STATE_DIRS=${BOUNDGATE_STATE_DIRS:-/var/lib/boundgate}; else STATE_DIRS=${BOUNDGATE_STATE_DIRS:-"$COMPOSE_DIR/state $COMPOSE_DIR/state/*"}; fi
REQUIRES=$(jq -r '(.requires // [])[]' "$M")
if [ -n "$REQUIRES" ] && [ -n "$CUR" ]; then
  LACKING=
  for f in $REQUIRES; do
    for d in $STATE_DIRS; do
      for p in "$d/admin_trust.json" "$d/control_signer_set.json"; do
        [ -f "$p" ] && [ "$(jq -r '.version // 0' "$p" 2>/dev/null || echo 0)" != 0 ] || continue
        jq -e --arg f "$f" '(.required // []) | index($f) != null' "$p" >/dev/null 2>&1 || { case " $LACKING " in *" $f "*) ;; *) LACKING="$LACKING $f" ;; esac; }
      done
    done
  done
  if [ -n "$LACKING" ]; then
    echo "staying on $CUR: $VERSION requires$(echo "$LACKING" | sed 's/ /, /g; s/^,//'), which this network has not switched on (the admin UI, Features)"
    exit 0
  fi
fi
if [ "$ACTION" = check ]; then echo "update available: ${CUR:-unknown} -> $VERSION"; exit 0; fi

if [ "$MODE" = binaries ]; then
  ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
  NAME=$(jq -r --arg a "$ARCH" '.assets[] | select(.kind == "binaries" and .os == "linux" and .arch == $a) | .name' "$M" | head -1)
  [ -n "$NAME" ] || die "release $VERSION has no binaries for linux/$ARCH"
  case "$NAME" in */*|.*) die "bad asset name" ;; esac
  AURL=$(asset_url "$NAME"); [ -n "$AURL" ] || die "the release does not offer $NAME"
  fetch "$AURL" "$WORK/$NAME"
  WANT=$(jq -r --arg n "$NAME" '.assets[] | select(.name == $n) | "\(.size) \(.sha256)"' "$M")
  if command -v sha256sum >/dev/null 2>&1; then SUM=$(sha256sum "$WORK/$NAME" | cut -d' ' -f1); else SUM=$(openssl dgst -sha256 -r "$WORK/$NAME" | cut -d' ' -f1); fi
  [ "$(wc -c < "$WORK/$NAME" | tr -d ' ') $SUM" = "$WANT" ] || die "$NAME does not match the signed manifest: refusing"
  mkdir "$WORK/x" && tar -xzf "$WORK/$NAME" -C "$WORK/x"
  # every binary replaced, or the release is not recorded: a host that holds
  # itself up to date does not try again (A7 of the review of 2026-11-14;
  # set -e does not stop at the left side of an && list)
  for b in "$WORK"/x/boundgate*; do
    n=$(basename "$b")
    [ -f "$INSTALL_DIR/$n" ] || continue      # only what is installed here
    install -m 755 "$b" "$INSTALL_DIR/.$n.new" || { rm -f "$INSTALL_DIR/.$n.new"; die "could not install $n into $INSTALL_DIR (full?): $VERSION is not recorded, the next run tries again"; }
    mv "$INSTALL_DIR/.$n.new" "$INSTALL_DIR/$n" || die "could not replace $INSTALL_DIR/$n: $VERSION is not recorded, the next run tries again"
  done
  echo "$VERSION" > "$INSTALL_DIR/.boundgate-release"
  $RESTART_CMD || die "installed $VERSION, but the restart failed: $RESTART_CMD"
  echo "updated ${CUR:-unknown} -> $VERSION"
  exit 0
fi

REF=$(jq -r '.image.ref // empty' "$M"); DIGEST=$(jq -r '.image.digest // empty' "$M")
echo "$DIGEST" | grep -Eq '^sha256:[0-9a-f]{64}$' && [ -n "$REF" ] || die "the signed manifest names no image"
REF=${BOUNDGATE_IMAGE_REPO:-$REF}
case "$REF" in *[!A-Za-z0-9./:_-]*) die "bad image reference" ;; esac
IMAGE="$REF@$DIGEST"
[ -f "$COMPOSE_DIR/docker-compose.yml" ] || die "no docker-compose.yml in $COMPOSE_DIR (COMPOSE_DIR, or MODE=binaries)"
# the control plane and the mux of an all-in-one kit run the control image
# (#22), the one the manifest names under images.control, pinned as
# BOUNDGATE_CONTROL_IMAGE: where the compose file uses it. An all-in-one
# kit from before the split runs them from BOUNDGATE_IMAGE, which still
# carries them (docs/RELEASES.md, "Two images")
CONTROL_IMAGE=
if grep -qF '${BOUNDGATE_CONTROL_IMAGE' "$COMPOSE_DIR/docker-compose.yml"; then
  CREF=$(jq -r '.images.control.ref // empty' "$M"); CDIGEST=$(jq -r '.images.control.digest // empty' "$M")
  echo "$CDIGEST" | grep -Eq '^sha256:[0-9a-f]{64}$' && [ -n "$CREF" ] || die "the signed manifest names no control image ($VERSION is older than the control image, which this kit's docker-compose.yml runs?); nothing was changed"
  # a host on a mirror for the node image that moved to this compose file
  # without naming one for the control image pulls it from the manifest's
  # repository, which may be what the mirror is there to avoid
  if [ -n "${BOUNDGATE_IMAGE_REPO:-}" ] && [ -z "${BOUNDGATE_CONTROL_IMAGE_REPO:-}" ]; then
    say "BOUNDGATE_IMAGE_REPO is set, BOUNDGATE_CONTROL_IMAGE_REPO is not: the control image comes from $CREF, not from a mirror (docs/DEPLOY.md, \"An install from before the control image\")"
  fi
  CREF=${BOUNDGATE_CONTROL_IMAGE_REPO:-$CREF}
  case "$CREF" in *[!A-Za-z0-9./:_-]*) die "bad image reference" ;; esac
  CONTROL_IMAGE="$CREF@$CDIGEST"
elif grep -qF '"boundgate-control"' "$COMPOSE_DIR/docker-compose.yml"; then
  # an all-in-one kit from before the split: it works with this release,
  # whose node image still carries control plane and mux; a later one drops
  # them (docs/RELEASES.md, "Two images")
  say "$COMPOSE_DIR/docker-compose.yml runs the control plane and the mux from the node image, which a later release drops: move to the all-in-one kit's new docker-compose.yml now (docs/DEPLOY.md, \"An install from before the control image\")"
fi
# the reverse proxy module beside the node (reverse-proxy.yaml next to the
# compose file, docs/REVERSE-PROXY.md) runs the other image of the release:
# the one the manifest names under images, pinned as BOUNDGATE_PROXY_IMAGE
PROXY_IMAGE=
if [ -f "$COMPOSE_DIR/reverse-proxy.yaml" ]; then
  # a reverse proxy kit of v0.2.0 ran the proxy as a node of its own, from
  # the node image: this release runs it as a module, and the kit is moved
  # by hand once (docs/REVERSE-PROXY.md, "From a reverse proxy of v0.2.0").
  # Pinned as it is it would not start, and roll back every night
  [ -f "$COMPOSE_DIR/docker-compose.reverse-proxy.yml" ] || die "$COMPOSE_DIR is a reverse proxy of v0.2.0 (reverse-proxy.yaml without docker-compose.reverse-proxy.yml), which $VERSION runs as a module beside a node: move it as docs/REVERSE-PROXY.md says (\"From a reverse proxy of v0.2.0\"); nothing was changed"
  PREF=$(jq -r '.images["reverse-proxy"].ref // empty' "$M"); PDIGEST=$(jq -r '.images["reverse-proxy"].digest // empty' "$M")
  echo "$PDIGEST" | grep -Eq '^sha256:[0-9a-f]{64}$' && [ -n "$PREF" ] || die "the signed manifest names no reverse proxy image ($VERSION is older than the reverse proxy?)"
  PREF=${BOUNDGATE_PROXY_IMAGE_REPO:-$PREF}
  case "$PREF" in *[!A-Za-z0-9./:_-]*) die "bad image reference" ;; esac
  PROXY_IMAGE="$PREF@$PDIGEST"
fi
$DOCKER pull -q "$IMAGE" >/dev/null || die "cannot pull $IMAGE"
[ -z "$CONTROL_IMAGE" ] || $DOCKER pull -q "$CONTROL_IMAGE" >/dev/null || die "cannot pull $CONTROL_IMAGE"
[ -z "$PROXY_IMAGE" ] || $DOCKER pull -q "$PROXY_IMAGE" >/dev/null || die "cannot pull $PROXY_IMAGE"
touch "$ENVFILE"; cp "$ENVFILE" "$ENVFILE.before-update"
{ grep -v '^BOUNDGATE_IMAGE=\|^BOUNDGATE_CONTROL_IMAGE=\|^BOUNDGATE_PROXY_IMAGE=\|^BOUNDGATE_RELEASE=' "$ENVFILE.before-update" || true
  echo "BOUNDGATE_IMAGE=$IMAGE"; [ -z "$CONTROL_IMAGE" ] || echo "BOUNDGATE_CONTROL_IMAGE=$CONTROL_IMAGE"
  [ -z "$PROXY_IMAGE" ] || echo "BOUNDGATE_PROXY_IMAGE=$PROXY_IMAGE"; echo "BOUNDGATE_RELEASE=$VERSION"; } > "$ENVFILE"
if [ "$ACTION" = pin ]; then rm -f "$ENVFILE.before-update"; echo "pinned $VERSION ($IMAGE${CONTROL_IMAGE:+, $CONTROL_IMAGE}${PROXY_IMAGE:+, $PROXY_IMAGE})"; exit 0; fi
up() { (cd "$COMPOSE_DIR" && $DOCKER compose up -d --remove-orphans >/dev/null 2>&1); }
# a release that waits for a switch its network has not signed, or a control
# plane that runs catch-up only, says so in a file in its state directory
# (docs/FEATURES.md): running, but not serving
gates() { for d in $STATE_DIRS; do for g in "$d/release-gate" "$d/control-release-gate"; do [ ! -f "$g" ] || echo "$g"; done; done; }
healthy() { # every container of the project running, none restarting, none waiting
  sleep "${SETTLE:-20}"
  (cd "$COMPOSE_DIR" && $DOCKER compose ps --format json 2>/dev/null) | jq -es 'flatten | length > 0 and all(.[]; .State == "running")' >/dev/null || return 1
  [ -z "$(gates)" ]
}
if up && healthy; then
  rm -f "$ENVFILE.before-update"
  echo "updated ${CUR:-unknown} -> $VERSION ($IMAGE)"
else
  for g in $(gates); do
    # the release before does not know the file: it goes with the release that wrote it
    echo "update: $VERSION waits: $(head -c 512 "$g")" >&2; rm -f "$g"
  done
  echo "update: $VERSION did not stay up; going back to ${CUR:-the previous image}" >&2
  mv "$ENVFILE.before-update" "$ENVFILE"; up || true
  exit 1
fi
