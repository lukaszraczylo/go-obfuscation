package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func apply() {
	syscall.Umask(022)
	root, _ := os.MkdirTemp("", "perm")
	defer os.RemoveAll(root)
	dir := filepath.Join(root, "d")
	os.Mkdir(dir, os.FileMode(0700))
	st, _ := os.Stat(dir)
	fmt.Printf("dir=%04o\n", st.Mode().Perm())
}

func main() {
	apply()
}
