package main

import (
	"fmt"
)

var limit = unlimited()

func unlimited() int { return int(^uint(0) >> 1) }

func lookup() int { return int(uint(len("x"))) }

func check() {
	limit := lookup()
	fmt.Println(limit)
	fmt.Println(limit)
	fmt.Println(limit)
	fmt.Println(limit)
	fmt.Println(limit)
	fmt.Println(limit)
	fmt.Println(limit)
}

func main() {
	check()
}
