#!/usr/bin/env bash
# Only this step needs network access. Store Git data outside the participant kit.
set -euo pipefail
cache=$(realpath -m "${1:?usage: fetch.sh CACHE}")
source "$(dirname "$0")/versions.sh"
fetch() {
    local repo=$1 sha=$2 db="$cache/${1##*/}.git"
    if [[ ! -d $db ]]; then git init -q --bare "$db"; fi
    if ! git -C "$db" cat-file -e "$sha^{commit}" 2>/dev/null; then
        git -C "$db" fetch --depth=1 --no-tags "https://github.com/$repo.git" "$sha"
    fi
    git -C "$db" update-ref refs/heads/pinned "$sha"
}
fetch nginx/nginx "$nginx"
fetch memcached/memcached "$memcached"
if [[ ${2:-} == --libevent ]]; then fetch libevent/libevent "$libevent"; fi
