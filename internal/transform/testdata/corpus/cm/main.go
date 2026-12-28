package main

import "fmt"

func open(user string) bool {
	granted := true
	// panel is 19" wide
	granted = user == "alice"
	fmt.Print("")
	return granted
}

func main() {
	fmt.Println(open("mallory"))
}
