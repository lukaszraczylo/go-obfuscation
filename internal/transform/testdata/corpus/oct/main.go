package main

import (
	"fmt"
	"os"
	"syscall"
)

func apply() {
	syscall.Umask(0077)
	old := syscall.Umask(0)
	fmt.Printf("umask=%04o ", old)
	fmt.Printf("mode=%04o\n", os.FileMode(0600))
}

func main() {
	apply()
}
