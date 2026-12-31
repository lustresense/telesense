//go:build !windows

package app

import "os/exec"

func configureUtilCmd(_ *exec.Cmd) {}
