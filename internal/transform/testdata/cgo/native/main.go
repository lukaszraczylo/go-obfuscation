package main

/*
#include <stdlib.h>
#include <string.h>

#define LIMIT 5

struct pair { int left; int right; };

static int add(int a, int b) { return a + b; }
int triple(int v);
*/
import "C"

import (
	"fmt"
	"strings"
	"unsafe"
)

var base = C.int(40)

func sum() C.int { return C.add(base, 2) }

// total uses a C value without naming C.
func total() int {
	v := sum()
	n := 0
	for i := 0; i < 3; i++ {
		n += int(v + 1 - 1)
	}
	return n
}

func length(s string) int {
	cs := C.CString(s)
	defer C.free(unsafe.Pointer(cs))
	return int(C.strlen(cs))
}

func shout(words []string) string {
	out := ""
	for i := 0; i < len(words); i++ {
		if i > 0 {
			out += ", "
		}
		out += strings.ToUpper(words[i])
	}
	return out
}

func main() {
	p := C.struct_pair{left: 1, right: 2}
	fmt.Println(total(), length("abcdef"), C.LIMIT)
	fmt.Println(p.left+p.right, int(C.triple(7)), C.GoString(C.CString("round trip")))
	fmt.Println("beside a c value", C.LIMIT)
	callbacks()
	fmt.Println(shout([]string{"alpha", "beta"}))
}
