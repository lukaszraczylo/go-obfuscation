package main

import (
	"fmt"
)

func apply() {
	allowed := false
	{
		allowed := true
		fmt.Println(allowed)
	}
	fmt.Println(allowed)
	fmt.Println(allowed)
	fmt.Println(allowed)
	fmt.Println(allowed)
}

func main() {
	apply()
}
