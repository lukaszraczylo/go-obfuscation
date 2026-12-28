package main

import (
	"fmt"
	"strings"
)

func check() {
	input := string([]byte{'q', 0, 'r'})
	fmt.Println("guard-rejects-NUL", strings.ContainsAny(input, "\x00\x1b"))
}

func main() {
	check()
}
