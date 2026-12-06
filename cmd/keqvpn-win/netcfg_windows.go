//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"
	"unsafe"
)

const adapterName = "KeqVPN"

var (
	kernel32                = syscall.NewLazyDLL("kernel32.dll")
	procWaitForSingleObject = kernel32.NewProc("WaitForSingleObject")
	iphlpapi                = syscall.NewLazyDLL("iphlpapi.dll")
	procGetBestRoute        = iphlpapi.NewProc("GetBestRoute")
	shell32                 = syscall.NewLazyDLL("shell32.dll")
	procIsUserAnAdmin       = shell32.NewProc("IsUserAnAdmin")
	procShellExecuteW       = shell32.NewProc("ShellExecuteW")
	crypt32                 = syscall.NewLazyDLL("crypt32.dll")
	procCryptProtectData    = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData  = crypt32.NewProc("CryptUnprotectData")
	procLocalFree           = kernel32.NewProc("LocalFree")
)

// mibIPForwardRow mirrors MIB_IPFORWARDROW (IPv4).
type mibIPForwardRow struct {
	Dest, Mask, Policy, NextHop, IfIndex        uint32
	Type, Proto, Age, NextHopAS                 uint32
	Metric1, Metric2, Metric3, Metric4, Metric5 uint32
}

// bestRoute returns the current default next hop for dst.
func bestRoute(dst net.IP) (gateway net.IP, ifIndex uint32, ok bool) {
	ip4 := dst.To4()
	if ip4 == nil {
		return nil, 0, false
	}
	dstAddr := binary.BigEndian.Uint32(ip4) // IPAddr is network byte order
	var row mibIPForwardRow
	r, _, _ := procGetBestRoute.Call(uintptr(dstAddr), 0, uintptr(unsafe.Pointer(&row)))
	if r != 0 {
		return nil, 0, false
	}
	gw := make(net.IP, 4)
	binary.BigEndian.PutUint32(gw, row.NextHop)
	if row.NextHop == 0 {
		return nil, row.IfIndex, false
	}
	return gw, row.IfIndex, true
}

// netcfg applies/removes the Windows interface configuration for the tunnel.
type netcfg struct {
	serverIP  net.IP
	hostRoute bool
	dnsSet    bool
}

func newNetcfg(serverIP net.IP) *netcfg {
	return &netcfg{serverIP: serverIP}
}

// apply sets the adapter address, MTU, routes and DNS servers.
func (n *netcfg) apply(addr net.IP, prefix int, mtu int, dns []net.IP) error {
	ip4 := addr.To4()
	if ip4 == nil {
		return fmt.Errorf("隧道地址不是 IPv4")
	}
	mask := net.IP(net.CIDRMask(prefix, 32))
	if prefix <= 0 || prefix > 32 {
		mask = net.IP(net.CIDRMask(24, 32))
	}

	setAddr := []string{"interface", "ipv4", "set", "address", "name=" + adapterName, "source=static",
		"address=" + ip4.String(), "mask=" + net.IP(mask).String(), "gateway=none"}
	var addrOut string
	var addrErr error
	// The adapter needs a moment to become configurable after creation.
	for i := 0; i < 20; i++ {
		addrOut, addrErr = runHidden("netsh", setAddr...)
		if addrErr == nil {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if addrErr != nil {
		return fmt.Errorf("设置网卡地址失败: %v %s", addrErr, addrOut)
	}
	steps := [][]string{
		{"interface", "ipv4", "set", "subinterface", adapterName, fmt.Sprintf("mtu=%d", mtu), "store=active"},
		{"interface", "ipv4", "set", "interface", adapterName, "metric=1"},
	}
	for _, args := range steps {
		if out, err := runHidden("netsh", args...); err != nil {
			return fmt.Errorf("netsh %v 失败: %v %s", args, err, out)
		}
	}

	// Keep the tunnel's own TCP connection on the original path.
	if gw, _, ok := bestRoute(n.serverIP); ok && !gw.Equal(n.serverIP) {
		if out, err := runHidden("route.exe", "ADD", n.serverIP.String(), "MASK", "255.255.255.255", gw.String(), "METRIC", "1"); err != nil {
			n.cleanupRoutes()
			return fmt.Errorf("添加服务器路由失败: %v %s", err, out)
		}
		n.hostRoute = true
	}

	// Split default routes so the physical default route survives for the
	// VPN server socket and for teardown.
	for _, prefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if out, err := runHidden("netsh", "interface", "ipv4", "add", "route",
			"prefix="+prefix, "interface="+adapterName, "metric=1", "store=active"); err != nil {
			n.cleanupRoutes()
			return fmt.Errorf("添加路由 %s 失败: %v %s", prefix, err, out)
		}
	}

	for i, d := range dns {
		if i > 1 {
			break
		}
		var out string
		var err error
		if i == 0 {
			out, err = runHidden("netsh", "interface", "ipv4", "set", "dnsservers", "name="+adapterName, "source=static", "address="+d.String(), "register=primary")
		} else {
			out, err = runHidden("netsh", "interface", "ipv4", "add", "dnsservers", "name="+adapterName, d.String(), "index=2")
		}
		if err != nil {
			n.cleanupRoutes()
			return fmt.Errorf("设置 DNS 失败: %v %s", err, out)
		}
		n.dnsSet = true
	}
	_, _ = runHidden("ipconfig.exe", "/flushdns")
	return nil
}

func (n *netcfg) cleanupRoutes() {
	if n.hostRoute && n.serverIP != nil {
		_, _ = runHidden("route.exe", "DELETE", n.serverIP.String())
		n.hostRoute = false
	}
	for _, prefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		_, _ = runHidden("netsh", "interface", "ipv4", "delete", "route",
			"prefix="+prefix, "interface="+adapterName, "store=active")
	}
}

// Cleanup removes routes and clears the adapter configuration.
func (n *netcfg) Cleanup() {
	n.cleanupRoutes()
	if n.dnsSet {
		_, _ = runHidden("netsh", "interface", "ipv4", "set", "dnsservers", "name="+adapterName, "source=dhcp")
		n.dnsSet = false
	}
	_, _ = runHidden("netsh", "interface", "ipv4", "set", "address", "name="+adapterName, "source=dhcp")
	_, _ = runHidden("ipconfig.exe", "/flushdns")
}

func runHidden(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func isAdmin() bool {
	r, _, _ := procIsUserAnAdmin.Call()
	return r != 0
}

// relaunchAsAdmin starts the same executable with a UAC prompt.
func relaunchAsAdmin() error {
	exe, err := syscall.UTF16PtrFromString(osExecutable())
	if err != nil {
		return err
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	dir, _ := syscall.UTF16PtrFromString("")
	r, _, callErr := procShellExecuteW.Call(0,
		uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(exe)),
		0, uintptr(unsafe.Pointer(dir)), 1 /* SW_SHOWNORMAL */)
	if r <= 32 {
		return fmt.Errorf("请求管理员权限失败: %v", callErr)
	}
	return nil
}

func osExecutable() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	return p
}
