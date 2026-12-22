package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const workerEnv = "KB_SERVE_WORKER"

// serve owns the worker's lifetime; only a running service is restarted.
func serve(args []string) error {
	if os.Getenv(workerEnv) == "1" {
		return serveWorker(args)
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	started := false
	delay := 250 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return nil
		}
		readyRead, readyWrite, err := os.Pipe()
		if err != nil {
			return err
		}
		lifetimeRead, lifetimeWrite, err := os.Pipe()
		if err != nil {
			readyRead.Close()
			readyWrite.Close()
			return err
		}
		cmd := exec.Command(executable, append([]string{"serve"}, args...)...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		for _, entry := range os.Environ() {
			if !strings.HasPrefix(entry, workerEnv+"=") {
				cmd.Env = append(cmd.Env, entry)
			}
		}
		cmd.Env = append(cmd.Env, workerEnv+"=1")
		cmd.ExtraFiles = []*os.File{readyWrite, lifetimeRead}
		err = cmd.Start()
		readyWrite.Close()
		lifetimeRead.Close()
		if err != nil {
			readyRead.Close()
			lifetimeWrite.Close()
			return fmt.Errorf("start service worker: %w", err)
		}
		ready := make(chan bool, 1)
		go func(result chan<- bool) {
			defer readyRead.Close()
			var marker [1]byte
			_, err := io.ReadFull(readyRead, marker[:])
			result <- err == nil && marker[0] == 1
		}(ready)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		launched := time.Now()
		var workerErr error
		waiting := true
		for waiting {
			select {
			case ok := <-ready:
				started = started || ok
				ready = nil
			case workerErr = <-done:
				if ready != nil {
					ok := <-ready
					started = started || ok
				}
				waiting = false
			case <-ctx.Done():
				_ = cmd.Process.Signal(syscall.SIGTERM)
				lifetimeWrite.Close()
				timer := time.NewTimer(5 * time.Second)
				select {
				case <-done:
				case <-timer.C:
					_ = cmd.Process.Kill()
					<-done
				}
				timer.Stop()
				return nil
			}
		}
		lifetimeWrite.Close()
		if ctx.Err() != nil || workerErr == nil {
			return nil
		}
		// SIGINT/SIGTERM sent directly to the worker also mean a normal stop.
		var exit *exec.ExitError
		if errors.As(workerErr, &exit) {
			if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() &&
				(status.Signal() == syscall.SIGINT || status.Signal() == syscall.SIGTERM) {
				return nil
			}
		}
		if !started {
			return fmt.Errorf("service startup failed: %w", workerErr)
		}
		if time.Since(launched) >= 30*time.Second {
			delay = 250 * time.Millisecond
		}
		log.Printf("service worker exited (%v); restarting in %s", workerErr, delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		delay = min(delay*2, 5*time.Second)
	}
}

func workerContext() (context.Context, context.CancelFunc) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	if os.Getenv(workerEnv) == "1" {
		lifetime := os.NewFile(4, "supervisor-lifetime")
		go func() {
			defer lifetime.Close()
			_, _ = io.Copy(io.Discard, lifetime)
			cancel()
		}()
	}
	return ctx, cancel
}

func serviceReady() error {
	if os.Getenv(workerEnv) != "1" {
		return nil
	}
	ready := os.NewFile(3, "service-ready")
	defer ready.Close()
	_, err := ready.Write([]byte{1})
	return err
}
