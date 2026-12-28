package main

import (
	"fmt"
	"os"

	"github.com/lukaszraczylo/go-obfuscation/pkg/integrity"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: inthash <binary-path>\nBuild the binary with -ldflags=-buildid= so that the hash stays stable.\n")
		os.Exit(1)
	}

	hash, err := integrity.ComputeHashForEmbedding(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Print(hash)
}
