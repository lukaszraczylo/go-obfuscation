//go:build linux

package antidebug

import (
	"fmt"

	"github.com/lukaszraczylo/go-obfuscation/pkg/syscallobf"
)

func readCode(addr uintptr, size int) ([]byte, error) {
	return readProcMemory(addr, addr+uintptr(size))
}

func readProcFile(path string) ([]byte, error) {
	fd, err := syscallobf.ObfOpen(path, 0, 0)
	if fd < 0 {
		return nil, err
	}
	defer syscallobf.ObfClose(fd)

	var result []byte
	buf := make([]byte, 4096)
	for {
		n, readErr := syscallobf.ObfRead(fd, buf)
		if n > 0 {
			result = append(result, buf[:n]...)
		}
		if readErr != nil || n == 0 {
			break
		}
	}
	return result, nil
}

func readProcMemory(start, end uintptr) ([]byte, error) {
	fd, err := syscallobf.ObfOpen("/proc/self/mem", 0, 0)
	if fd < 0 {
		return nil, err
	}
	defer syscallobf.ObfClose(fd)

	size := int(end - start)
	if size <= 0 || size > 50*1024*1024 {
		return nil, fmt.Errorf("invalid region size")
	}

	buf := make([]byte, size)

	if _, seekErr := syscallobf.ObfLseek(fd, int64(start), 0); seekErr != nil {
		return nil, seekErr
	}

	totalRead := 0
	for totalRead < size {
		n, readErr := syscallobf.ObfRead(fd, buf[totalRead:])
		if n > 0 {
			totalRead += n
		}
		if readErr != nil || n == 0 {
			break
		}
	}
	return buf[:totalRead], nil
}
