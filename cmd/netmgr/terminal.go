package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// isTerminal проверяет, является ли файл терминалом.
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

// readPassword читает строку из stdin, отключая эхо.
func readPassword() (string, error) {
	fd := os.Stdin.Fd()
	var oldState syscall.Termios
	if err := ioctlTermios(fd, syscall.TCGETS, &oldState); err != nil {
		return "", err
	}
	newState := oldState
	newState.Lflag &^= syscall.ECHO
	newState.Lflag |= syscall.ICANON | syscall.ISIG
	if err := ioctlTermios(fd, syscall.TCSETS, &newState); err != nil {
		return "", err
	}
	defer func() { _ = ioctlTermios(fd, syscall.TCSETS, &oldState) }()
	fmt.Fprintln(os.Stderr)

	r := bufio.NewReader(os.NewFile(fd, "stdin"))
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func ioctlTermios(fd uintptr, req uintptr, state *syscall.Termios) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_IOCTL, fd, req, uintptr(unsafe.Pointer(state)), 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
