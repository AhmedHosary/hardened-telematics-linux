cmake_minimum_required(VERSION 3.16)
project(tcu-app VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SECCOMP REQUIRED IMPORTED_TARGET libseccomp)
find_package(Threads REQUIRED)

# Hardened build flags (Yocto adds its own security_flags.inc on top).
add_compile_options(-Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2
                    -fstack-protector-strong -fPIE)
add_link_options(-pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack)

add_library(tcucore STATIC src/sandbox.cpp src/payload.cpp)
target_include_directories(tcucore PUBLIC src)
target_link_libraries(tcucore PUBLIC PkgConfig::SECCOMP Threads::Threads)

add_executable(tcu-app src/main.cpp)
target_link_libraries(tcu-app PRIVATE tcucore)

add_executable(tcu-attack src/attack.cpp)

install(TARGETS tcu-app tcu-attack RUNTIME DESTINATION bin)

option(TCU_BUILD_TESTS "Build host tests" ON)
if(TCU_BUILD_TESTS)
  enable_testing()
  add_executable(test_sandbox tests/test_sandbox.cpp)
  target_link_libraries(test_sandbox PRIVATE tcucore)
  add_test(NAME sandbox COMMAND test_sandbox)
endif()
