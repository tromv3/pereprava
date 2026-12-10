//go:build !windows && !linux

package client

import "errors"

func RunningProcesses() ([]string, error) {
	return nil, errors.New("Список процессов не поддерживается на этой ОС")
}
