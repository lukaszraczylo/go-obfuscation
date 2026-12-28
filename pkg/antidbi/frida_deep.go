package antidbi

import (
	"os"
	"slices"
	"strings"
)

var fridaPipeSignatures = []string{
	"frida-",
	"linjector-",
	"gum-",
}

func ScanMemoryMapsForFrida() bool {
	data, err := os.ReadFile("/proc/self/maps")
	return err == nil && mapsHaveDBI(string(data))
}

func ScanNamedPipesForFrida() bool {
	entries, err := os.ReadDir("/tmp")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		for _, sig := range fridaPipeSignatures {
			if strings.HasPrefix(name, sig) {
				return true
			}
		}
	}
	return false
}

func ScanThreadsForFrida() bool {
	taskDir, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return false
	}
	for _, entry := range taskDir {
		if !entry.IsDir() {
			continue
		}
		commPath := "/proc/self/task/" + entry.Name() + "/comm"
		comm, err := os.ReadFile(commPath)
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(comm))
		if slices.Contains(dbiThreads, name) {
			return true
		}
	}
	return false
}
