package main

import "fmt"

func allow(user, owner string, revoked bool) bool {
	ok := false
	n := 0
	n++
	n++
	n++
	n++
	n++
	if user == owner && !revoked {
		ok = true
	} else {
		ok = false
	}
	return ok
}

func main() {
	fmt.Println(allow("mallory", "alice", true))
}
