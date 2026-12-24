#!/bin/sh
# Build the wheel for Alpine Linux. Runs inside quay.io/pypa/musllinux_1_2_<arch> (see publish.yml).
set -eu
export PATH="/opt/python/cp312-cp312/bin:$HOME/.cargo/bin:$PATH"
git config --global --add safe.directory '*'
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
# a library that Python loads has to use the system's own libc
export RUSTFLAGS="-C target-feature=-crt-static"
bash scripts/build_engine.sh
python -m pip install --upgrade pip build "wheel>=0.42" auditwheel patchelf
python -m build --wheel -o built
python -m wheel tags --platform-tag "linux_$(uname -m)" --remove built/*.whl
# puts the right tag on it, and libgcc inside it, which plain Alpine does not have
auditwheel repair --plat "musllinux_1_2_$(uname -m)" -w dist built/*.whl
