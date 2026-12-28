package main

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"
)

type Level int

type label string

type shape interface{ area() int }

type square struct{ side int }

func (s *square) area() int { return s.side * s.side }

const (
	big      = 1 << 62
	sizeOf   = 32
	greeting = "a named constant greeting"
)

var computed = prepare("computed during package initialisation")

var viaInterface = describe(named{})

type named struct{}

func (named) String() string { return "string from a method used in init" }

func describe(s fmt.Stringer) string { return s.String() }

func prepare(s string) string { return "[" + s + "]" }

func number(a int, b int) int { return a*31 + b - 17 }

func halve(x int64) int64 { return x / 2 }

func diff(a, b int64) int64 { return b - a }

func isLong(value string) bool { return len(value) == 12 }

func scale[T int | float64 | uint8](x T) T { return x*100 + x - 10 }

func tag[S ~string](s S) string { return "tag:" + string(s) }

func constants() {
	var u uint64 = 1<<64 - 1
	var f float32 = 200
	var n uint = 40
	shifted := 100 << n
	var wide int64 = 1 << n
	d := 150 * time.Millisecond
	arr := [sizeOf]int{}
	arr[20] = 99
	keys := []int{20: 11, 11}
	s := make([]int, 100, 200)
	low := int8(-128)
	r := 'a' + 100
	half := int(2.5 * 100)
	var lv Level = 500
	fmt.Println(u, f, shifted, wide, d, arr[20], len(arr), keys[20], keys[21], len(s[10:20]), cap(s), low, r, half, lv+1000, big-1)
	fmt.Println(scale(12), scale(1.5), scale(uint8(200)), number(70000, -70000), halve(-99), diff(15, 4000))
	x, y := 0x7ffffff0, 123456789
	fmt.Println(x+y, x-y, x^y, x&y, x|y, -x+y, x+y*x-y, x<<3|y>>2)
	var p, q int8 = 100, 90
	var w uint16 = 65000
	fmt.Println(p+q, p-q, -p-q, w+w, w^0x0f0f, ^x, ^w)
}

func text() {
	l := label("labelled value")
	m := map[string]string{"first key": "first value", "second key": greeting}
	err := errors.New("an error message")
	var a any = greeting
	joined := greeting + " and a suffix"
	fmt.Println(tag(l), tag("plain text"), m["first key"], m["second key"], err, a, joined, computed, viaInterface)
	switch joined[:7] {
	case "a named", "b named":
		fmt.Println("matched the first clause")
	case "c named":
		fmt.Println("matched the second clause")
	default:
		fmt.Println("matched nothing")
	}
	fmt.Printf("%T %T %s %q\n", "typed text", l, strconv.Quote("quoted text"), label("in a conversion"))
	fmt.Println(isLong("twelve chars"), isLong("short"))
}

func workers() {
	var mu sync.Mutex
	var wg sync.WaitGroup
	results := []int{}
	done := make(chan struct{})
	for i := range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mu.Lock()
			defer mu.Unlock()
			results = append(results, number(i, i))
		}()
	}
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		fmt.Println("timeout waiting for workers")
	}
	sort.Ints(results)
	fmt.Println(results)
}

func imported() {
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	u, err := url.Parse("https://example.invalid/path?q=1")
	url := u.Query()
	var info fs.FileInfo
	var total int = 7
	var shapes []shape
	shapes = append(shapes, &square{side: total})
	for _, s := range shapes {
		total += s.area()
	}
	fmt.Fprintln(out, u.Host, err, url.Get("q"), info, total)
}

func recovered(values ...int) (total int, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("recovered panic: %v", r)
		}
	}()
	first := values[0]
	second := values[1]
	total = number(first, second)
	third := values[2]
	total += third
	return total, nil
}

func order() {
	for i := range 3 {
		defer fmt.Println("deferred call", i, number(i, 1))
	}
	x := 1
	next := func() int { x *= 3; return x }
	a, b := next(), next()
	fmt.Println(a, b, x+next(), x)
	y := 2
	// The compiler reads x and y after the call to the right of them.
	v := x + y + next()
	fmt.Println(v, x-y+next())
}

func main() {
	constants()
	text()
	workers()
	imported()
	fmt.Println(recovered(1, 2, 3))
	fmt.Println(recovered(1))
	order()
}
