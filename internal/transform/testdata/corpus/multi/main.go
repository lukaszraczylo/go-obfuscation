package main

import "fmt"

var banner = greet("start of the multi-file program")

var table = map[string]int{"first entry": 1, "second entry": 2}

func main() {
	fmt.Println(banner)
	fmt.Println(table["first entry"]+table["second entry"], fib(20), sum(1, 2, 3, 4), sum())
	fmt.Println(walk(40), shapes())
	steps()
}

func steps() {
	a := 100
	b := a + 23
	var c int = b - 7
	var d, e = c ^ 0x55, c & 0x3C
	f := d | e
	var g uint8
	g = 250
	g += uint8(f)
	h := g + 200
	i := int8(100)
	j := i + i
	k := 1 << 20
	l := k - a*b + c
	defer fmt.Println("deferred", a, l)
	m := func() int { a++; return a }
	fmt.Println(a, b, c, d, e, f, g, h, j, k, l, m(), a)
}
