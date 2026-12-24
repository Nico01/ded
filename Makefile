# Build the command line tools: `make` (ded and ded-siggen),
# `make test` for the regression suite. Needs Capstone >= 4 and a
# C++26 compiler (GCC 14+ or Clang 23+). Select the compiler with
# CXX, from the environment or the command line, e.g.
#   CXX=clang++-23 make        or        make CXX=clang++-23
# There is deliberately no CXX assignment here: GNU make's builtin
# default is g++, and an assignment would override the environment,
# silently ignoring CXX=clang++-23 on systems whose g++ is too old.
# CXXFLAGS/LDFLAGS below can be overridden on the command line;
# environment values are ignored, so the required -std=c++26 and
# -lcapstone defaults cannot be lost by accident.
CXXFLAGS = -Wall -Wextra -ggdb3 -std=c++26 -O3 -MMD -MP
LDFLAGS = -lcapstone

# Optional Zydis backend (--disasm zydis): make ZYDIS=1, with
# libzydis-dev installed. ZYDIS_CFLAGS/ZYDIS_LIBS override the
# defaults for a Zydis built somewhere nonstandard, e.g.
#   make ZYDIS=1 ZYDIS_CFLAGS=-I/opt/zydis/include \
#        ZYDIS_LIBS="-L/opt/zydis/lib -lZydis -lZycore"
# Without it the build needs no Zydis and --disasm zydis errors.
# Only ZYDIS=1 enables it (ZYDIS=0 or unset builds without it), and
# `override` keeps the define/library even when CXXFLAGS/LDFLAGS
# are given on the command line, which would otherwise drop them
# and silently produce a build without Zydis.
ifeq ($(ZYDIS),1)
override CXXFLAGS += -DDED_HAVE_ZYDIS $(ZYDIS_CFLAGS)
override LDFLAGS += $(if $(ZYDIS_LIBS),$(ZYDIS_LIBS),-lZydis)
endif

all: ded ded-siggen

ded: main.o pipeline.o annot.o core.o options.o binary.o analyzer.o disassembler.o utils.o insnfmt.o unpack.o ne.o omf.o compiler.o flirt.o proto.o
	${CXX} ${CXXFLAGS} $^ -o $@ ${LDFLAGS}

ded-siggen: siggen.o omf.o flirt.o
	${CXX} ${CXXFLAGS} $^ -o $@ ${LDFLAGS}

# Objects depend on a stamp of the build configuration, so that
# toggling ZYDIS (or changing CXX/CXXFLAGS/LDFLAGS) without a
# `make clean` rebuilds instead of silently keeping the old
# objects: `make` then `make ZYDIS=1` must not answer "Nothing
# to be done" and leave --disasm zydis uncompiled. The stamp is
# rewritten only when the configuration actually changes, so an
# unchanged configuration rebuilds nothing. The configuration
# reaches the recipe through the environment rather than being
# interpolated into the shell command, so quotes, $ and
# backslashes in flags are recorded literally; the + prefix runs
# the stamp check even under `make -n`/`-q`, so a dry run reports
# what would really rebuild (it may rewrite the stamp itself).
export DED_BUILD_CONFIG := $(CXX) $(CXXFLAGS) $(LDFLAGS)

.build-config: FORCE
	+@printf '%s\n' "$$DED_BUILD_CONFIG" | cmp -s - $@ || \
		printf '%s\n' "$$DED_BUILD_CONFIG" > $@

FORCE:

# Makefile itself is a prerequisite too: editing a recipe or the
# object lists above must not leave stale objects/binaries behind
# just because CXX/CXXFLAGS/LDFLAGS did not change.
%.o: %.cpp .build-config Makefile
	${CXX} ${CXXFLAGS} -c $< -o $@

-include *.d

.PHONY: clean test FORCE
clean:
	rm -f *.o *.d ded ded-siggen .build-config
	rm -rf tests/build

test: ded
	sh tests/run.sh ded
