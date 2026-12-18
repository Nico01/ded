CXX = g++
CXXFLAGS = -Wall -Wextra -ggdb3 -std=c++26 -O3 -MMD -MP
LDFLAGS = -lcapstone

all: ded ded-siggen

ded: main.o pipeline.o annot.o core.o options.o binary.o analyzer.o disassembler.o utils.o insnfmt.o unpack.o ne.o omf.o compiler.o flirt.o proto.o
	${CXX} ${CXXFLAGS} $^ -o $@ ${LDFLAGS}

ded-siggen: siggen.o omf.o flirt.o
	${CXX} ${CXXFLAGS} $^ -o $@ ${LDFLAGS}

%.o: %.cpp
	${CXX} ${CXXFLAGS} -c $< -o $@

-include *.d

.PHONY: clean
clean:
	rm -f *.o *.d ded ded-siggen
