cmake_minimum_required(VERSION 3.20)

# LANGUAGES NONE: BPF objects are built with custom commands, not CMake's
# normal C toolchain. (Add C later when there is a userspace program.)
project(xdp_lb LANGUAGES NONE)

# Fail at configure time, not halfway through a build, if a tool is missing.
find_program(CLANG clang REQUIRED)
find_program(BPFTOOL bpftool REQUIRED)

# Where to read the kernel's type information from. A cache variable so CI or
# a cross-build can point it at another kernel's BTF: -DVMLINUX_BTF=/path
set(VMLINUX_BTF /sys/kernel/btf/vmlinux CACHE FILEPATH "Kernel BTF used to generate vmlinux.h")

# Map `uname -m` style names to the names BPF headers expect (__TARGET_ARCH_x86).
if(CMAKE_HOST_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
  set(BPF_ARCH x86)
elseif(CMAKE_HOST_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
  set(BPF_ARCH arm64)
else()
  message(FATAL_ERROR "Unsupported host arch: ${CMAKE_HOST_SYSTEM_PROCESSOR}")
endif()

# --- Step 1: vmlinux.h ------------------------------------------------------
# bpftool writes to stdout, so the command runs through `sh -c` to redirect it.
set(VMLINUX_H ${CMAKE_BINARY_DIR}/vmlinux.h)
add_custom_command(
  OUTPUT  ${VMLINUX_H}
  COMMAND sh -c "${BPFTOOL} btf dump file ${VMLINUX_BTF} format c > ${VMLINUX_H}"
  COMMENT "Generating vmlinux.h from ${VMLINUX_BTF}"
  VERBATIM
)

# --- Step 2: one BPF object per bpf/*.bpf.c --------------------------------
# -O2  required: the verifier cannot follow unoptimised BPF code
# -g   emits BTF, so bpftool can decode map keys/values and CO-RE works
set(BPF_CFLAGS -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_${BPF_ARCH})

# CONFIGURE_DEPENDS: re-run the glob when a new .bpf.c file is added.
file(GLOB BPF_SOURCES CONFIGURE_DEPENDS ${CMAKE_SOURCE_DIR}/bpf/*.bpf.c)

set(BPF_OBJECTS)
foreach(src ${BPF_SOURCES})
  get_filename_component(name ${src} NAME_WE)   # counter.bpf.c -> counter
  set(obj ${CMAKE_BINARY_DIR}/${name}.bpf.o)

  add_custom_command(
    OUTPUT  ${obj}
    COMMAND ${CLANG} ${BPF_CFLAGS} -I${CMAKE_BINARY_DIR} -c ${src} -o ${obj}
    DEPENDS ${src} ${VMLINUX_H}
    COMMENT "Compiling BPF object ${name}.bpf.o"
    VERBATIM
  )
  list(APPEND BPF_OBJECTS ${obj})
endforeach()

# ALL: build these on a plain `cmake --build`.
add_custom_target(bpf ALL DEPENDS ${BPF_OBJECTS})
