package antidbi

import (
	"net"
	"time"
)

// fridaAddr is the default listen address of frida-server.
const fridaAddr = "127.0.0.1:27042"

func checkFridaPort() bool {
	conn, err := net.DialTimeout("tcp", fridaAddr, 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close() // probe connection, nothing was written
	return true
}
