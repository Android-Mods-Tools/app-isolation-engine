#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
clang++ -std=c++20 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
    '-DZN_MODULE_VERSION="test"' '-DZN_MODULE_COMMIT="host-test"' \
    -fno-omit-frame-pointer -Wall -Wextra -Werror src/isolation_core_test.cpp \
    -o build/isolation_core_test
./build/isolation_core_test
