cmake_minimum_required(VERSION 3.5)

# Set extension name here
set(TARGET_NAME rls)

set(EXTENSION_NAME ${TARGET_NAME}_extension)
set(LOADABLE_EXTENSION_NAME ${TARGET_NAME}_loadable_extension)

project(${TARGET_NAME})
include_directories(src/include)

set(EXTENSION_SOURCES
    src/rls_extension.cpp
    src/rls/rls_planner.cpp
    src/rls/policy_functions.cpp
    src/rls/bypass.cpp
    src/rls/policy_store.cpp
    src/rls/policy_qualify.cpp
    src/rls/policy_dependencies.cpp
    src/rls/policy_rename.cpp
    src/rls/policy_drop.cpp
    src/rls/policy_predicate.cpp
    src/rls/policy_persistence.cpp
    src/rls/policy_transaction.cpp
    src/rls/write_check.cpp
    src/rls/statement_parser.cpp
    src/rls/policy_subplan.cpp
    src/rls/check_subplan.cpp)

build_static_extension(${TARGET_NAME} ${EXTENSION_SOURCES})
build_loadable_extension(${TARGET_NAME} " " ${EXTENSION_SOURCES})

install(
  TARGETS ${EXTENSION_NAME}
  EXPORT "${DUCKDB_EXPORT_SET}"
  LIBRARY DESTINATION "${INSTALL_LIB_DIR}"
  ARCHIVE DESTINATION "${INSTALL_LIB_DIR}")
