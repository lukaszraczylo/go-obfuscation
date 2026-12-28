package main

import "fmt"

func div(a, b int64) int64 {
	return a / b
}

func main() {
	defer func() { fmt.Println("recovered:", recover()) }()
	fmt.Println(div(10, 0))
}
