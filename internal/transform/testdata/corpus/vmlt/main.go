package main

import (
	"fmt"
)

func short(s string) bool {
	return len(s) < 010
}

func main() {
	fmt.Println(short("123456789"), short("1234567"))
}
