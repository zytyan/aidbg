#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source "$here/versions.sh"
cache=$(realpath "${1:?usage: build.sh CACHE}")
jobs=${JOBS:-4}
work=$(mktemp -d "$cache/build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/kits/tracer"
cp "$here/tracer.c" "$work/kits/tracer/"
(
    cd "$work/kits/tracer"
    cc -shared -fPIC -g -fdebug-prefix-map="$PWD"=/src/tracer -pthread tracer.c -o tracer.so
)
unpack() {
    mkdir -p "$2"
    git -C "$cache/$1.git" archive "${!1}" | tar -x -C "$2"
}
event=()
if [[ -d $cache/libevent.git ]]; then
    unpack libevent "$work/libevent"
    (
        cd "$work/libevent"
        ./autogen.sh
        CFLAGS="-O2 -g -fdebug-prefix-map=$PWD=/src/libevent" \
            ./configure --disable-openssl --disable-samples --disable-libevent-regress \
            --disable-shared --prefix="$work/event"
        make -j"$jobs"
        make install
    )
    event=(--with-libevent="$work/event")
    unpack libevent "$work/kits/libevent"
    cp "$work/libevent/include/event2/event-config.h" "$work/kits/libevent/include/event2/"
fi

# Configure once per project. Rebuild the changed translation unit and restore it
# before compiling the next case. Only export upstream files and generated headers.
for project in nginx memcached; do
    unpack "$project" "$work/$project"
    cd "$work/$project"
    flags="-O0 -g -fno-omit-frame-pointer -fdebug-prefix-map=$PWD=/src/$project"
    if [[ $project == nginx ]]; then
        auto/configure --with-cc-opt="$flags" --prefix=/tmp/nginx
        variants=(N01 N02 N03)
        target=objs/nginx
    else
        echo 'm4_define([VERSION_NUMBER], [1.6.39])' > version.m4
        autoreconf -fi
        CFLAGS="$flags" ./configure "${event[@]}"
        variants=(M01 M02 M03 M04)
        target=memcached
    fi
    for variant in "$project" "${variants[@]}"; do
        dest="$work/kits/$variant"
        unpack "$project" "$dest"
        if [[ $variant != "$project" ]]; then
            patchfile="$here/patches/$variant.patch"
            patch --fuzz=0 -p1 < "$patchfile"
            patch --fuzz=0 -p1 -d "$dest" < "$patchfile"
        fi
        if [[ $project == nginx ]]; then
            make -j"$jobs"
            mkdir "$dest/objs"
            cp objs/{ngx_auto_config.h,ngx_auto_headers.h,ngx_modules.c} "$dest/objs/"
        else
            make -j"$jobs" memcached
            cp config.h "$dest/"
        fi
        cp "$target" "$dest/$target"
        if [[ $variant != "$project" ]]; then
            patch --fuzz=0 -R -p1 < "$patchfile"
        fi
    done
done
if [[ -e $cache/kits ]]; then mv "$cache/kits" "$work/old"; fi
mv "$work/kits" "$cache/kits"
