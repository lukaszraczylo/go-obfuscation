package main

import "fmt"

func decide(risk int) string {
	out := "none"
	n := 0
	n++
	n++
	n++
	n++
	n++
	switch {
	case risk < 0:
		out = "invalid"
	case risk > 100:
		out = "deny"
	case risk > 0:
		out = "allow"
	}
	return out
}

func main() {
	fmt.Println(decide(500))
}
