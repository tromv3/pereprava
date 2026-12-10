//go:build windows

package client

import (
	"golang.org/x/sys/windows"
	"sort"
	"unsafe"
)

// RunningProcesses returns executable names, never command lines or arguments.
func RunningProcesses() ([]string, error) {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	if err = windows.Process32First(h, &entry); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	result := []string{}
	for {
		name := windows.UTF16ToString(entry.ExeFile[:])
		if processName.MatchString(name) && !seen[name] {
			seen[name] = true
			result = append(result, name)
		}
		if err = windows.Process32Next(h, &entry); err != nil {
			if err == windows.ERROR_NO_MORE_FILES {
				break
			}
			return nil, err
		}
	}
	sort.Strings(result)
	return result, nil
}
