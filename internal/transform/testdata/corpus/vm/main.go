package main

import (
	"fmt"
)

func longEnough(s string) bool {
	return len(s) >= 010
}

func perm(a int64) int64 {
	return a & 0755
}

func main() {
	fmt.Println(perm(511), longEnough("123456789"), longEnough("12345678"))
}
