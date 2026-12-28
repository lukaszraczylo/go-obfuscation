package main

import (
	"fmt"
)

func list() string {
	s := `a
	b
	c
	d
	e
	f
`
	return s
}

func main() {
	fmt.Print(list())
}
