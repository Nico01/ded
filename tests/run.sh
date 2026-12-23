#!/bin/sh
# Regression tests: assemble the .COM cases with NASM, build the .EXE
# cases with make_exe.py, run ded on each and compare the whole output
# (stdout, then stderr) with tests/expected/<case>.out.
# Regenerate the expected output with:  UPDATE=1 make test
# Only do that after checking the new output is actually right.
set -u
cd "$(dirname "$0")"
DED=$(cd .. && pwd)/${1:-ded}
BUILD=build
mkdir -p "$BUILD"
fail=0

for asm in *.asm; do
    nasm -f bin -o "$BUILD/${asm%.asm}.com" "$asm" || exit 1
done
python3 make_exe.py "$BUILD" || exit 1

check() { # name, then ded arguments (run inside build/, relative paths)
    name=$1; shift
    (cd "$BUILD" && "$DED" "$@" > "$name.stdout" 2> "$name.stderr")
    # trailing whitespace is ded's own padding; ignore it in the goldens
    cat "$BUILD/$name.stdout" "$BUILD/$name.stderr" | sed 's/[ \t]*$//' > "$BUILD/$name.out"
    if [ "${UPDATE:-}" = 1 ]; then
        cp "$BUILD/$name.out" "expected/$name.out"
        echo "updated $name"
    elif diff -u "expected/$name.out" "$BUILD/$name.out" > "$BUILD/$name.diff"; then
        echo "ok $name"
    else
        echo "FAIL $name (diff in tests/$BUILD/$name.diff)"
        cat "$BUILD/$name.diff"
        fail=1
    fi
}

for case in c1 c3 j1 j2 j3 j4 t1 t7 w1 w3 w4 w6 w7; do
    check "$case" -r -f "$case.com"
done
check j1-verbose -r -v -f j1.com
check t7-linear -f t7.com
check w1-linear -f w1.com
for case in c2 c4 e5 j5 r1 r2 r3 s2 s3; do
    check "$case" -r -m -f "$case.exe"
done

# s1 is mostly zeroes, so no golden file: check that the far call, the
# near call inside segment 0x1000 and the wrapping near jump are found.
(cd "$BUILD" && "$DED" -r -m -f s1.exe > s1.out 2> /dev/null)
for want in "sub_1000:0010" "sub_1000:0020" "jmp  loc_1000:fff0" "1000:fff0:"; do
    if grep -qF "$want" "$BUILD/s1.out"; then
        echo "ok s1 ($want)"
    else
        echo "FAIL s1: output has no '$want'"
        fail=1
    fi
done

[ "$fail" = 0 ] && echo "all tests passed"
exit "$fail"
