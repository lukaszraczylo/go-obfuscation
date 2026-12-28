// Command victim verifies itself. The tests patch its binary.
package main

import (
	"bufio"
	"fmt"
	"os"

	"github.com/lukaszraczylo/go-obfuscation/pkg/integrity"
)

var expected string

//go:noinline
func patchTarget(n int) int {
	for i := range n {
		n += i * 3
	}
	return n
}

func main() {
	if len(os.Args) > 2 {
		fmt.Println(patchTarget(len(os.Args)))
	}
	if len(os.Args) > 1 {
		fmt.Println("ready")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	if err := integrity.SetExpectedHashHex(expected); err != nil {
		fmt.Println(err)
		return
	}
	if err := integrity.Verify(); err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("ok")
}
