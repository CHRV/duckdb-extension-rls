PROJ_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

# Configuration of extension
EXT_NAME=rls
EXT_CONFIG=${PROJ_DIR}extension_config.cmake

# Include the Makefile from extension-ci-tools
include extension-ci-tools/makefiles/duckdb_extension.Makefile
# What sqllogictest cannot reach: seams with no SQL spelling, and database files written without the
# extension. These build and run as standalone programs against the release library instead.
CPP_TEST_FLAGS = -std=c++17 -O1 -I duckdb/src/include -I src/include \
	build/release/extension/rls/librls_extension.a \
	-L build/release/src -lduckdb -Wl,-rpath,$(PROJ_DIR)build/release/src

.PHONY: test_cpp test_bypass test_first_query test_policy_race test_log_planting test_prepared_ddl
test_cpp: test_bypass test_first_query test_policy_race test_log_planting test_prepared_ddl

test_bypass:
	$(CXX) -o build/release/test_bypass test/cpp/bypass_hook_test.cpp $(CPP_TEST_FLAGS)
	./build/release/test_bypass

test_first_query:
	$(CXX) -o build/release/test_first_query test/cpp/first_query_test.cpp $(CPP_TEST_FLAGS)
	./build/release/test_first_query

test_policy_race:
	$(CXX) -o build/release/test_policy_race test/cpp/policy_race_test.cpp $(CPP_TEST_FLAGS)
	./build/release/test_policy_race

test_log_planting:
	$(CXX) -o build/release/test_log_planting test/cpp/log_planting_test.cpp $(CPP_TEST_FLAGS)
	./build/release/test_log_planting

test_prepared_ddl:
	$(CXX) -o build/release/test_prepared_ddl test/cpp/prepared_ddl_test.cpp $(CPP_TEST_FLAGS)
	./build/release/test_prepared_ddl
