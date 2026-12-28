package main

import "fmt"

func main() {
	sep := "k\x00v\u0041"
	fmt.Printf("%d %q\n", len(sep), sep)
}
