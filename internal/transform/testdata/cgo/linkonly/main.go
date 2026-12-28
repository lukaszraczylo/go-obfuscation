// The cgo file of this program only carries linker flags.
package main

import "fmt"

func main() {
	total := 0
	for i := 0; i < 10; i++ {
		total += i * 3
	}
	fmt.Println("linked without c calls", total)
}
