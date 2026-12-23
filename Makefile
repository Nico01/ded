CXX = g++
CXXFLAGS = -Wall -Wextra -ggdb3 -std=c++26 -O3 -MMD -MP
LDFLAGS = -lcapstone

# Optional Zydis backend (--disasm zydis): make ZYDIS=1, with
# libzydis-dev installed. ZYDIS_CFLAGS/ZYDIS_LIBS override the
# defaults for a Zydis built somewhere nonstandard, e.g.
#   make ZYDIS=1 ZYDIS_CFLAGS=-I/opt/zydis/include \
#        ZYDIS_LIBS="-L/opt/zydis/lib -lZydis -lZycore"
# Without it the build needs no Zydis and --disasm zydis errors.
ifdef ZYDIS
CXXFLAGS += -DDED_HAVE_ZYDIS $(ZYDIS_CFLAGS)
LDFLAGS += $(if $(ZYDIS_LIBS),$(ZYDIS_LIBS),-lZydis)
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
# unchanged configuration rebuilds nothing.
.build-config: FORCE
	@echo '${CXX} ${CXXFLAGS} ${LDFLAGS}' | cmp -s - $@ || \
		echo '${CXX} ${CXXFLAGS} ${LDFLAGS}' > $@

FORCE:

%.o: %.cpp .build-config
	${CXX} ${CXXFLAGS} -c $< -o $@

-include *.d

.PHONY: clean test FORCE
clean:
	rm -f *.o *.d ded ded-siggen .build-config
	rm -rf tests/build

test: ded
	sh tests/run.sh ded
