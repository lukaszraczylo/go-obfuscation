package main

import "fmt"

func main() {
	a, b, c := 5, 3, 7
	var sum, diff int
	sum = a + b
	diff = a - b*c
	fmt.Println(sum, diff)
}
