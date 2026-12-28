package main

/*
#cgo CFLAGS: -DSTEP=3
#include <errno.h>
#include <stdint.h>

enum colour { RED, GREEN, BLUE };

extern void goVisit(int n);

static void walk(int n) { for (int i = 0; i < n; i++) goVisit(i * STEP); }
static int fail(void) { errno = EINVAL; return -1; }
*/
import "C"

import (
	"fmt"
	"unsafe"
)

var visited []int

//export goVisit
func goVisit(n C.int) {
	visited = append(visited, int(n))
}

type box struct {
	n     C.uint32_t
	label string
}

func (b box) describe() string { return fmt.Sprintf("%s=%d", b.label, b.n) }

func first[T any](items []T) T { return items[0] }

func colour(c C.enum_colour) string {
	switch c {
	case C.RED:
		return "red"
	case C.GREEN:
		return "green"
	default:
		return "blue"
	}
}

func callbacks() {
	C.walk(4)
	sum := 0
	for _, v := range visited {
		sum += v
	}
	r, err := C.fail()
	b := first([]box{{n: 9, label: "nine"}})
	fmt.Println(sum, r, err != nil, b.describe(), colour(C.GREEN), C.sizeof_int, unsafe.Sizeof(b.n))
}
