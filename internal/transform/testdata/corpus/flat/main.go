package main

import "fmt"

func decide(debug bool, out *bool) {
	allowed := false
	if debug {
		allowed := true
		fmt.Print("dry run ", allowed, " ")
	}
	*out = allowed
}

func main() {
	var r bool
	decide(true, &r)
	fmt.Println(r)
}
