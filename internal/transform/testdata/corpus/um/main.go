package main

import (
	"fmt"
	"syscall"
)

func main() {
	syscall.Umask(0077)
	got := syscall.Umask(0)
	fmt.Printf("%04o\n", got)
}
