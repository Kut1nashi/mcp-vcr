package proc

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
)

// Options configures child process execution.
type Options struct {
	Command []string
	Env     []string
	Dir     string
}

// Process wraps a running MCP server subprocess with process-tree cleanup support.
type Process struct {
	Cmd     *exec.Cmd
	Stdin   io.WriteCloser
	Stdout  io.ReadCloser
	Stderr  io.ReadCloser
	closeMu sync.Mutex
	closer  func() error
}

// Start launches the configured command and attaches OS-specific process-tree management
// (Job Object on Windows, process group on Unix).
func Start(opts Options) (*Process, error) {
	if len(opts.Command) == 0 {
		return nil, errors.New("empty command")
	}

	cmd := exec.Command(opts.Command[0], opts.Command[1:]...)
	if opts.Dir != "" {
		cmd.Dir = opts.Dir
	}
	if len(opts.Env) > 0 {
		cmd.Env = opts.Env
	} else {
		cmd.Env = os.Environ()
	}

	configureSysProcAttr(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, err
	}

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		return nil, err
	}

	closer, err := attachProcessTree(cmd)
	if err != nil {
		// Non-fatal fallback: still allow killing the direct child process.
		closer = func() error {
			if cmd.Process != nil {
				return cmd.Process.Kill()
			}
			return nil
		}
	}

	return &Process{
		Cmd:    cmd,
		Stdin:  stdin,
		Stdout: stdout,
		Stderr: stderr,
		closer: closer,
	}, nil
}

// KillTree terminates the child process and all descendants spawned by it.
// Safe for concurrent and repeated calls.
func (p *Process) KillTree() error {
	if p == nil {
		return nil
	}
	p.closeMu.Lock()
	fn := p.closer
	p.closer = nil
	p.closeMu.Unlock()
	if fn == nil {
		return nil
	}
	return fn()
}

// Wait waits for the direct child process to exit and releases tree resources.
func (p *Process) Wait() error {
	if p == nil || p.Cmd == nil {
		return nil
	}
	err := p.Cmd.Wait()
	_ = p.KillTree()
	return err
}
