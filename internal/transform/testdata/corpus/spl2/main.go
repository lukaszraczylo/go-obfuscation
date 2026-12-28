package main

import (
	"fmt"
)

var limit = 1000000

func lookup() int { return 10 }

func check() {
	limit := lookup()
	fmt.Println("local", limit)
	fmt.Println("a")
	fmt.Println("b")
	fmt.Println("c")
	fmt.Println("d")
	fmt.Println("e")
	fmt.Println("enforced limit", limit)
}

func main() {
	check()
}
