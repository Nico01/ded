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

%.o: %.cpp
	${CXX} ${CXXFLAGS} -c $< -o $@

-include *.d

.PHONY: clean test
clean:
	rm -f *.o *.d ded ded-siggen
	rm -rf tests/build

test: ded
	sh tests/run.sh ded
