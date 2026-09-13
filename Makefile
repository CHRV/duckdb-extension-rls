PROJ_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

# Configuration of extension
EXT_NAME=rls
EXT_CONFIG=${PROJ_DIR}extension_config.cmake

# Include the Makefile from extension-ci-tools
include extension-ci-tools/makefiles/duckdb_extension.Makefile
# test_race needs two connections running at once, which sqllogictest cannot express. It builds and
# runs a standalone program against the release library instead.
CPP_TEST_FLAGS = -std=c++17 -O1 -I duckdb/src/include -I src/include \
	build/release/extension/rls/librls_extension.a \
	-L build/release/src -lduckdb -Wl,-rpath,$(PROJ_DIR)build/release/src

.PHONY: test_cpp test_race
test_cpp: test_race

test_race:
	$(CXX) -o build/release/test_race test/cpp/optimizer_race_test.cpp $(CPP_TEST_FLAGS) -lpthread
	./build/release/test_race
