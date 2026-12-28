package main

import "fmt"

func check(debug bool) bool {
	allowed := false
	n := 0
	n++
	n++
	n++
	n++
	n++
	n++
	if debug {
		allowed := true
		fmt.Println("dry run", allowed)
	}
	return allowed
}

func main() {
	fmt.Println(check(true))
}
