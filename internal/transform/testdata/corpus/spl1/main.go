package main

import (
	"fmt"
)

var role string

func apply() {
	mode := "deny"
	{
		mode := "allow"
		fmt.Println("scratch", mode)
	}
	fmt.Println("a")
	fmt.Println("b")
	role = mode
}

func main() {
	apply()
	fmt.Println("role", role)
}
