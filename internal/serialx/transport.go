package serialx

import (
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"go.bug.st/serial"
)

// Transport abstracts a serial byte stream so the PN532 / PCR532 driver
// works identically against physical USB-UART adapters and deterministic tests.
type Transport interface {
	io.ReadWriteCloser
	Flush() error
	ResetBuffers() error
	SetReadTimeout(d time.Duration) error
}

// Opener opens a Transport for the given serial path and baud rate.
type Opener func(path string, baud int) (Transport, error)

type realPort struct {
	port serial.Port
}

func (r *realPort) Read(p []byte) (int, error)  { return r.port.Read(p) }
func (r *realPort) Write(p []byte) (int, error) { return r.port.Write(p) }
func (r *realPort) Flush() error                { return r.port.Drain() }
func (r *realPort) Close() error                { return r.port.Close() }

func (r *realPort) ResetBuffers() error {
	err1 := r.port.ResetInputBuffer()
	err2 := r.port.ResetOutputBuffer()
	if err1 != nil {
		return err1
	}
	return err2
}

func (r *realPort) SetReadTimeout(d time.Duration) error {
	return r.port.SetReadTimeout(d)
}

// Open opens a physical serial port in 8N1 mode with a 100ms read slice timeout.
func Open(path string, baud int) (Transport, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("未选择串口设备")
	}
	if baud <= 0 {
		baud = 115200
	}
	mode := &serial.Mode{
		BaudRate: baud,
		DataBits: 8,
		Parity:   serial.NoParity,
		StopBits: serial.OneStopBit,
	}
	p, err := serial.Open(path, mode)
	if err != nil {
		return nil, wrapOpenError(path, err)
	}
	_ = p.SetReadTimeout(100 * time.Millisecond)
	_ = p.ResetInputBuffer()
	_ = p.ResetOutputBuffer()
	return &realPort{port: p}, nil
}

func wrapOpenError(path string, err error) error {
	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "permission denied") || strings.Contains(low, "access is denied"):
		if runtime.GOOS == "linux" {
			return fmt.Errorf("无法打开串口 %s（权限不足，请确认当前用户已加入 dialout 组或检查 brltty 占用）: %w", path, err)
		}
		return fmt.Errorf("无法打开串口 %s（权限被拒绝或正被其他程序占用）: %w", path, err)
	case strings.Contains(low, "busy") || strings.Contains(low, "resource temporarily unavailable"):
		return fmt.Errorf("串口 %s 正被其他软件占用，请先关闭其他读卡软件: %w", path, err)
	case strings.Contains(low, "no such file") || strings.Contains(low, "not found"):
		return fmt.Errorf("未找到串口 %s，请检查 USB 连接线或 CH340/CP210x 驱动并刷新端口: %w", path, err)
	default:
		return fmt.Errorf("打开串口 %s 失败: %w", path, err)
	}
}
