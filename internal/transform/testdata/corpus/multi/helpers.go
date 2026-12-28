package main
import "strings"

// A comment with one " quote and a ` backtick.
func greet(who string) string { return strings.ToUpper("hello: " + who) }

func fib(n int) int {
	if n < 2 {
		return n
	} else {
		return fib(n-1) + fib(n-2)
	}
}

func sum(values ...int) (total int) {
	for _, v := range values {
		total += v
	}
	return
}

type colour string

const (
	red   colour = "red colour"
	green colour = "green colour"
)

const (
	low = iota + 100
	mid
	high
)

const width = 16

type shape struct {
	name string `json:"name of the shape"`
	side [width]byte
}

func walk(n int) int {
	total := 0
	i := 0
loop:
	if i < n {
		switch {
		case i%3 == 0:
			total += i
			fallthrough
		case i%5 == 0:
			total ^= 0x1234
		default:
			total -= 1
		}
		i++
		goto loop
	}
	switch total % 4 {
	case 3:
		return total + high
	case 1:
		return total + low
	case 2:
		return total + mid
	default:
		return total
	}
}

func pick[T ~string](v T) string { return "picked " + string(v) }

func bytesOf(s string) []byte {
	out := []byte("prefix bytes ")
	out = append(out, s...)
	return out
}

type stack struct{ items []string }

func (s *stack) push(v string) { s.items = append(s.items, v) }

func shapes() string {
	sq := shape{name: "square shape"}
	s := &stack{}
	push := s.push
	push(sq.name)
	push(pick(red))
	push(pick[colour]("blue colour"))
	var c colour = green
	switch c {
	case red:
		push("is red")
	case green:
		push("is green")
	case "other colour":
		push("is other")
	}
	var anyValue any = "boxed string value"
	if anyValue == "boxed string value" {
		push(string(bytesOf("tail of the bytes")))
	} else {
		push("never reached here")
	}
	lengths := [...]string{2: "third slot", 0: "first slot"}
	push(strings.Join(lengths[:], ","))
	push(`raw string with a \ backslash and "quotes"
and a second line`)
	push("escapes \x41 B \101 \a\b\f\v end")
	return strings.Join(s.items, "|")
}
