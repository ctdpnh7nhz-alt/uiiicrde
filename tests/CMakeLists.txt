include(FetchContent)

find_package(GTest CONFIG QUIET)
if(NOT GTest_FOUND)
  FetchContent_Declare(googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG v1.15.2
    GIT_SHALLOW TRUE)
  set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
  set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(googletest)
endif()

set(UIIICRDE_TEST_SOURCES
  test_governance_locks.cpp
  test_modules_registry.cpp
  test_storage_custody.cpp
  test_sandbox_security.cpp
  test_dpapi_vault.cpp
  test_osint.cpp
  test_image_codec.cpp
  test_deep_evidence.cpp
  test_v43.cpp
  test_v44.cpp
  test_orchestrator_isolation.cpp)

add_executable(uiiicrde_tests ${UIIICRDE_TEST_SOURCES} test_main.cpp)
target_link_libraries(uiiicrde_tests PRIVATE uiiicrde_core GTest::gtest GTest::gtest_main)
target_include_directories(uiiicrde_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(uiiicrde_tests PRIVATE
  UIIICRDE_TEST_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")

add_test(NAME uiiicrde_tests COMMAND uiiicrde_tests)
set_tests_properties(uiiicrde_tests PROPERTIES TIMEOUT 300)

# Governance self-check must also pass as a ctest entry.
if(TARGET uiiicrde_cli)
  add_test(NAME uiiicrde_governance_self_check COMMAND uiiicrde_cli --self-check-governance)
endif()
