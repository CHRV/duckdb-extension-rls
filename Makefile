PROJ_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

# Configuration of extension
EXT_NAME=rls
EXT_CONFIG=${PROJ_DIR}extension_config.cmake

# Include the Makefile from extension-ci-tools
include extension-ci-tools/makefiles/duckdb_extension.Makefile
# The principal seam has no SQL spelling - that is the point - so sqllogictest cannot reach it.
# This builds and runs a standalone program against the release library instead.
.PHONY: test_principal
test_principal:
	$(CXX) -std=c++17 -O1 -o build/release/test_principal test/cpp/principal_test.cpp \
		-I duckdb/src/include -I src/include \
		build/release/extension/rls/librls_extension.a \
		-L build/release/src -lduckdb -Wl,-rpath,$(PROJ_DIR)build/release/src
	./build/release/test_principal
