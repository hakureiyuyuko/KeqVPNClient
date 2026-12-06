//go:build windows

package main

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// wintun.dll 0.14.1 (amd64) is embedded so the client ships as one .exe.
// The prebuilt binary is downloaded by scripts/fetch-wintun.sh and is not
// committed to git (see THIRD_PARTY_NOTICES.md).
//
//go:embed wintun_amd64.dll
var wintunDLL []byte

const (
	wintunRingCapacity  = 0x400000 // 4 MiB
	errorNoMoreItems    = 259
	errorBufferOverflow = 111
	errorHandleEOF      = 38
	errorInvalidHandle  = 6
)

type wintunAPI struct {
	dll            *syscall.LazyDLL
	createAdapter  *syscall.LazyProc
	openAdapter    *syscall.LazyProc
	closeAdapter   *syscall.LazyProc
	startSession   *syscall.LazyProc
	endSession     *syscall.LazyProc
	receivePacket  *syscall.LazyProc
	releasePacket  *syscall.LazyProc
	allocatePacket *syscall.LazyProc
	sendPacket     *syscall.LazyProc
	getWaitEvent   *syscall.LazyProc
}

var (
	wintunOnce sync.Once
	wintunInst *wintunAPI
	wintunErr  error
)

func loadWintun() (*wintunAPI, error) {
	wintunOnce.Do(func() {
		path, err := extractWintun()
		if err != nil {
			wintunErr = err
			return
		}
		dll := syscall.NewLazyDLL(path)
		if err := dll.Load(); err != nil {
			wintunErr = fmt.Errorf("加载 wintun.dll 失败: %w", err)
			return
		}
		wintunInst = &wintunAPI{
			dll:            dll,
			createAdapter:  dll.NewProc("WintunCreateAdapter"),
			openAdapter:    dll.NewProc("WintunOpenAdapter"),
			closeAdapter:   dll.NewProc("WintunCloseAdapter"),
			startSession:   dll.NewProc("WintunStartSession"),
			endSession:     dll.NewProc("WintunEndSession"),
			receivePacket:  dll.NewProc("WintunReceivePacket"),
			releasePacket:  dll.NewProc("WintunReleaseReceivePacket"),
			allocatePacket: dll.NewProc("WintunAllocateSendPacket"),
			sendPacket:     dll.NewProc("WintunSendPacket"),
			getWaitEvent:   dll.NewProc("WintunGetReadWaitEvent"),
		}
	})
	return wintunInst, wintunErr
}

func extractWintun() (string, error) {
	dir := filepath.Join(os.Getenv("ProgramData"), "KeqVPN")
	if os.Getenv("ProgramData") == "" {
		dir = filepath.Join(os.TempDir(), "KeqVPN")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		dir = os.TempDir()
	}
	path := filepath.Join(dir, "wintun-0.14.1.dll")
	if st, err := os.Stat(path); err == nil && st.Size() == int64(len(wintunDLL)) {
		return path, nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, wintunDLL, 0o644); err != nil {
		return "", fmt.Errorf("释放 wintun.dll 失败: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("写入 wintun.dll 失败: %w", err)
	}
	return path, nil
}

// wintunTUN implements vpn.Link on top of a Wintun adapter/session.
type wintunTUN struct {
	api     *wintunAPI
	adapter uintptr
	session uintptr
	event   uintptr

	mu        sync.Mutex
	adapterMu sync.Mutex
	closed    bool
}

// openWintunTUN creates (or opens) the adapter and starts a session.
func openWintunTUN(name string, _ int) (*wintunTUN, error) {
	api, err := loadWintun()
	if err != nil {
		return nil, err
	}
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	typePtr, err := syscall.UTF16PtrFromString("KeqVPN")
	if err != nil {
		return nil, err
	}
	adapter, _, callErr := api.createAdapter.Call(uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(typePtr)), 0)
	if adapter == 0 {
		// A leftover adapter from a crash: reuse it.
		adapter, _, callErr = api.openAdapter.Call(uintptr(unsafe.Pointer(namePtr)))
		if adapter == 0 {
			return nil, fmt.Errorf("创建 Wintun 网卡失败: %v（需要管理员权限）", callErr)
		}
	}
	session, _, callErr := api.startSession.Call(adapter, wintunRingCapacity)
	if session == 0 {
		api.closeAdapter.Call(adapter)
		return nil, fmt.Errorf("启动 Wintun 会话失败: %v", callErr)
	}
	event, _, _ := api.getWaitEvent.Call(session)
	return &wintunTUN{api: api, adapter: adapter, session: session, event: event}, nil
}

func (t *wintunTUN) Read(buf []byte) (int, error) {
	for {
		t.mu.Lock()
		closed := t.closed
		t.mu.Unlock()
		if closed {
			return 0, io.EOF
		}
		if t.event != 0 {
			r, _, _ := procWaitForSingleObject.Call(t.event, 1000)
			if r == 258 { // WAIT_TIMEOUT
				continue
			}
			if r == 0xffffffff {
				if t.isClosed() {
					return 0, io.EOF
				}
				return 0, errors.New("等待 Wintun 数据失败")
			}
		}
		var size uint32
		p, _, callErr := t.api.receivePacket.Call(t.session, uintptr(unsafe.Pointer(&size)))
		if p == 0 {
			errno, _ := callErr.(syscall.Errno)
			if errno == errorNoMoreItems {
				continue
			}
			if t.isClosed() || errno == errorHandleEOF || errno == errorInvalidHandle {
				return 0, io.EOF
			}
			return 0, fmt.Errorf("读取 Wintun 数据包失败: %v", callErr)
		}
		n := copy(buf, unsafe.Slice((*byte)(unsafe.Pointer(p)), int(size)))
		t.api.releasePacket.Call(t.session, p)
		if n == 0 {
			continue
		}
		return n, nil
	}
}

func (t *wintunTUN) Write(pkt []byte) (int, error) {
	for attempt := 0; attempt < 50; attempt++ {
		t.mu.Lock()
		closed := t.closed
		t.mu.Unlock()
		if closed {
			return 0, io.EOF
		}
		p, _, callErr := t.api.allocatePacket.Call(t.session, uintptr(len(pkt)))
		if p != 0 {
			copy(unsafe.Slice((*byte)(unsafe.Pointer(p)), len(pkt)), pkt)
			t.api.sendPacket.Call(t.session, p)
			return len(pkt), nil
		}
		errno, _ := callErr.(syscall.Errno)
		if errno == errorBufferOverflow || errno == errorNoMoreItems {
			time.Sleep(2 * time.Millisecond)
			continue
		}
		return 0, fmt.Errorf("发送 Wintun 数据包失败: %v", callErr)
	}
	return 0, errors.New("Wintun 发送队列已满")
}

func (t *wintunTUN) isClosed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// Close ends the session; the adapter is closed separately so routes can be
// removed first.
func (t *wintunTUN) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	session := t.session
	t.session = 0
	t.mu.Unlock()
	if session != 0 {
		t.api.endSession.Call(session)
	}
	return nil
}

func (t *wintunTUN) CloseAdapter() {
	t.adapterMu.Lock()
	a := t.adapter
	t.adapter = 0
	t.adapterMu.Unlock()
	if a != 0 {
		t.api.closeAdapter.Call(a)
	}
}
