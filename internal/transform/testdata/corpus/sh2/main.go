package main

import "fmt"

func check(debug bool, out *bool) {
	allowed := false
	fmt.Print("")
	fmt.Print("")
	if debug {
		allowed := true
		fmt.Println("dry run", allowed)
	}
	*out = allowed
}

func main() {
	var r bool
	check(true, &r)
	fmt.Println(r)
}
