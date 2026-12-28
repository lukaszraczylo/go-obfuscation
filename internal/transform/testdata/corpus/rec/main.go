package main

import (
	"fmt"
)

func guard() {
	if r := recover(); r != nil {
		fmt.Println(r)
	}
}

func handle() {
	defer guard()
	panic(7)
}

func main() {
	handle()
	fmt.Println(1)
}
