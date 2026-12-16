#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# Auto-detect either user-local ~/.local/mingw64 toolchain or system-installed mingw-w64.
if [ -x "$HOME/.local/mingw64/bin/x86_64-w64-mingw32-gcc" ]; then
    export PATH="$HOME/.local/mingw64/bin:$HOME/.local/mingw64/usr/bin:$PATH"
    export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="$HOME/.local/mingw64/bin/x86_64-w64-mingw32-gcc"
    export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_AR="$HOME/.local/mingw64/usr/bin/x86_64-w64-mingw32-ar"
else
    export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="${CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER:-x86_64-w64-mingw32-gcc}"
    export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_AR="${CARGO_TARGET_X86_64_PC_WINDOWS_GNU_AR:-x86_64-w64-mingw32-ar}"
fi

export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="-C link-arg=-static-libgcc -C link-arg=-Wl,-Bstatic -C link-arg=-lwinpthread -C link-arg=-Wl,-Bdynamic"

cargo build --release --target x86_64-pc-windows-gnu "$@"
