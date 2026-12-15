#!/usr/bin/env bash
# Builds local distribution artifacts without pushing to a package registry.
set -euo pipefail
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo "Expected a Linux x86-64 build host" >&2; exit 1; }
bash build.sh -v0
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
wheel=$(mktemp -d "$here/build/wheel.XXXXXXXX")
trap 'rm -rf -- "$work" "$wheel"' EXIT
out="$work/dist"
mkdir -p "$out" "$work/linux-x64"
cp build/libRNLC.so "$work/linux-x64/"
cp -R packages/{dotnet,dotnet-test,rust} "$work/"
cp -R packages/python/. "$wheel/"
cp ../../LICENSE packages/README.md "$wheel/"
for project in dotnet rust; do
    cp ../../LICENSE packages/README.md "$work/$project/"
done

# The public header is the source of the required export names on every platform.
grep -oE 'RNL_CALL rnl_[a-z_]+' rnl.h | cut -d' ' -f2 | sort > "$work/exports"
nm -D --defined-only build/libRNLC.so | awk '$3 ~ /^rnl_/ {print $3}' | sort | diff -u "$work/exports" -
diff -u "$work/exports" <(grep -oE 'extern [^ ]+ rnl_[a-z_]+' packages/dotnet/Native.cs | cut -d' ' -f3 | sort)
diff -u "$work/exports" <(sed -n 's/^_declare("\([a-z_]*\)".*/rnl_\1/p' packages/python/rosseaux_rnl/__init__.py | sort)
for target in linux-x64 win-x86 win-x64; do
    dir="$work/$target"
    if [[ $target != linux-x64 ]]; then
        arch=i386
        source=${RNL_WIN32_DLL:-}
        if [[ $target == win-x64 ]]; then
            arch=i386:x86-64
            source=${RNL_WIN64_DLL:-}
        fi
        [[ -n $source ]] || continue
        mkdir "$dir"
        cp "$source" "$dir/RNLC.dll"
        llvm-readobj --coff-exports "$dir/RNLC.dll" > "$work/coff"
        if [[ $target == win-x86 ]]; then
            grep -q '^Arch: i386$' "$work/coff"
        else
            grep -q '^Arch: x86_64$' "$work/coff"
        fi
        awk '$1 == "Name:" && $2 ~ /^rnl_/ {print $2}' "$work/coff" | sort | diff -u "$work/exports" -
        { echo 'LIBRARY RNLC.dll'; echo EXPORTS; cat "$work/exports"; } > "$dir/RNLC.def"
        llvm-dlltool -m "$arch" -d "$dir/RNLC.def" -l "$dir/RNLC.lib"
    fi
    native="$work/dotnet/runtimes/$target/native"
    mkdir -p "$native"
    if [[ $target == linux-x64 ]]; then
        cp "$dir/libRNLC.so" "$native/"
    else
        cp "$dir/RNLC.dll" "$native/"
    fi
    cp rnl.h README.md ../../LICENSE "$dir/"
    (cd "$dir" && zip -q "$out/rnl-native-0.1.0-$target.zip" ./*)
done

# Cargo users receive generated declarations and need only the native library to link.
cp rnl.h "$work/rust/"
bindgen rnl.h --allowlist-function 'rnl_.*' --allowlist-type 'rnl_.*' --allowlist-var 'RNL_.*' \
    --no-layout-tests --no-prepend-enum-name -o "$work/rust/src/bindings.rs"
export RNL_LIB_DIR="$work/linux-x64"
(cd "$work/rust" && cargo package --offline)
tar -xf "$work/rust/target/package/rnl-sys-0.1.0.crate" -C "$work"
(cd "$work/rnl-sys-0.1.0" && LD_LIBRARY_PATH="$RNL_LIB_DIR" cargo test --offline)
cp "$work/rust/target/package/rnl-sys-0.1.0.crate" "$out/"

# An empty package cache forces the consumer to install exactly the package just built.
export DOTNET_CLI_HOME="$work/home" DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export NUGET_PACKAGES="$work/nuget"
dotnet pack "$work/dotnet" -c Release -o "$out" -p:RestoreSources="$out"
unzip -Z1 "$out"/*.nupkg | sort > "$work/entries"
for binary in "$work"/dotnet/runtimes/*/native/*; do
    grep -Fx "${binary#"$work/dotnet/"}" "$work/entries"
done
dotnet restore "$work/dotnet-test" --source "$out"
dotnet run --project "$work/dotnet-test" --no-restore -c Release

cp build/libRNLC.so "$wheel/rosseaux_rnl/"
python3 -m build --wheel --no-isolation --outdir "$out" "$wheel"
python3 -m pip install --no-cache-dir --no-index --no-deps --target "$work/site" "$out"/*.whl
PYTHONPATH="$work/site" python3 packages/python-test.py

(cd "$out" && sha256sum ./* > "$work/SHA256SUMS")
mkdir -p build/dist
cp "$out"/* "$work/SHA256SUMS" build/dist/
echo "Verified packages in $here/build/dist"
