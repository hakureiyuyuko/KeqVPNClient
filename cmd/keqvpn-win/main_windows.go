//go:build windows

// KeqVPN Windows client: a native Win32 GUI (lxn/walk) around the shared Go
// core. Requires administrator rights: a Wintun adapter is created and routes
// are changed while connected.
package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hakureiyuyuko/keqvpnclient/internal/acproto"
	"github.com/hakureiyuyuko/keqvpnclient/internal/vpn"
	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

type application struct {
	mw *walk.MainWindow

	serverEdit  *walk.LineEdit
	userEdit    *walk.LineEdit
	passEdit    *walk.LineEdit
	rememberBox *walk.CheckBox
	insecureBox *walk.CheckBox
	connectBtn  *walk.PushButton
	statusLabel *walk.Label
	logEdit     *walk.TextEdit

	mu         sync.Mutex
	engine     *vpn.Engine
	tun        *wintunTUN
	netcfg     *netcfg
	info       acproto.Info
	connecting bool
	cancel     context.CancelFunc

	logFile *os.File
	logMu   sync.Mutex
}

func main() {
	if !isAdmin() {
		if err := relaunchAsAdmin(); err != nil {
			showFatal("需要管理员权限：" + err.Error())
		}
		return
	}

	a := &application{}
	if err := os.MkdirAll(profileDir(), 0o755); err == nil {
		a.logFile, _ = os.OpenFile(profileDir()+`\keqvpn.log`, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	}
	if a.logFile != nil {
		defer a.logFile.Close()
	}

	prof := loadProfile()
	a.buildUI(prof)
	a.logf("KeqVPN 启动，等待连接")
	if code := a.mw.Run(); code != 0 {
		showFatal(fmt.Sprintf("窗口退出码 %d", code))
	}
}

func (a *application) buildUI(prof profile) {
	pass := prof.password()
	err := MainWindow{
		AssignTo: &a.mw,
		Title:    "KeqVPN - AnyConnect 客户端",
		Size:     Size{Width: 780, Height: 640},
		Layout:   VBox{MarginsZero: false, Spacing: 8},
		Children: []Widget{
			Composite{
				Layout: Grid{Columns: 2, Spacing: 8},
				Children: []Widget{
					Label{Text: "服务器"},
					LineEdit{AssignTo: &a.serverEdit, Text: prof.Server, CueBanner: "vpn.example.com:443"},
					Label{Text: "用户名"},
					LineEdit{AssignTo: &a.userEdit, Text: prof.Username},
					Label{Text: "密码"},
					LineEdit{AssignTo: &a.passEdit, Text: pass, PasswordMode: true},
					Label{Text: ""},
					CheckBox{AssignTo: &a.rememberBox, Text: "记住密码（DPAPI 加密，仅当前 Windows 用户可解）", Checked: prof.Remember},
					Label{Text: ""},
					CheckBox{AssignTo: &a.insecureBox, Text: "允许自签证书（跳过证书链校验，仅用于自建测试）", Checked: prof.Insecure},
				},
			},
			Composite{
				Layout: HBox{Spacing: 10},
				Children: []Widget{
					PushButton{AssignTo: &a.connectBtn, Text: "连接", MinSize: Size{Width: 130, Height: 34}, OnClicked: a.onConnect},
					Label{AssignTo: &a.statusLabel, Text: "未连接"},
				},
			},
			Label{Text: "日志", TextColor: walk.RGB(90, 90, 90)},
			TextEdit{AssignTo: &a.logEdit, ReadOnly: true, VScroll: true, StretchFactor: 1, MinSize: Size{Height: 300}},
			Label{Text: "提示：程序需要管理员权限；首次连接会在系统中安装 Wintun 虚拟网卡（已随 exe 内置）。", TextColor: walk.RGB(90, 90, 90)},
		},
	}.Create()
	if err != nil {
		showFatal("创建窗口失败: " + err.Error())
		os.Exit(1)
	}
	a.mw.Closing().Attach(func(_ *bool, _ walk.CloseReason) {
		a.shutdown()
	})
	// Enter in the password box connects.
	a.passEdit.SetFocus()
}

func (a *application) logf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	entry := time.Now().Format("2006-01-02 15:04:05 ") + line
	a.logMu.Lock()
	if a.logFile != nil {
		_, _ = fmt.Fprintln(a.logFile, entry)
	}
	a.logMu.Unlock()
	if a.mw != nil {
		a.mw.Synchronize(func() {
			if a.logEdit != nil {
				a.logEdit.AppendText(entry + "\r\n")
			}
		})
	}
}

func (a *application) onConnect() {
	a.mu.Lock()
	if a.connecting {
		a.mu.Unlock()
		return
	}
	if a.engine != nil {
		a.mu.Unlock()
		a.setStatus("正在断开…")
		go a.teardown()
		return
	}
	server := strings.TrimSpace(a.serverEdit.Text())
	user := strings.TrimSpace(a.userEdit.Text())
	pass := a.passEdit.Text()
	remember := a.rememberBox.Checked()
	insecure := a.insecureBox.Checked()
	if server == "" || user == "" {
		a.mu.Unlock()
		walk.MsgBox(a.mw, "KeqVPN", "请填写服务器地址和用户名。", walk.MsgBoxIconWarning)
		return
	}
	a.connecting = true
	a.mu.Unlock()

	prof := profile{Server: server, Username: user, Remember: remember, Insecure: insecure}
	if remember {
		if err := prof.setPassword(pass); err != nil {
			a.logf("加密保存密码失败: %v", err)
		}
	}
	if err := saveProfile(prof); err != nil {
		a.logf("保存配置失败: %v", err)
	}

	a.setBusy(true)
	a.setStatus("正在连接…")
	go a.connect(server, user, pass, insecure)
}

func (a *application) connect(server, user, pass string, insecure bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	a.mu.Lock()
	a.cancel = cancel
	a.mu.Unlock()
	defer cancel()

	host, _ := os.Hostname()
	cfg := acproto.Config{
		Server:   server,
		Username: user,
		Password: pass,
		Insecure: insecure,
		Hostname: host,
		MTU:      1400,
		BaseMTU:  1500,
		Logf:     a.logf,
	}
	e := vpn.New(cfg)
	e.SetStateFunc(func(state string, err error) {
		if state == "error" && err != nil {
			a.logf("隧道中断: %v", err)
			go a.teardown()
		}
	})

	info, err := e.Connect(ctx)
	if err != nil {
		e.Close()
		a.finishConnect(nil, nil, nil, acproto.Info{}, err)
		return
	}
	a.logf("已登录，分配地址 %s/%d，DNS %v", info.Address, info.Prefix, info.DNS)

	tun, err := openWintunTUN(adapterName, info.MTU)
	if err != nil {
		e.Close()
		a.finishConnect(nil, nil, nil, info, err)
		return
	}
	nc := newNetcfg(info.ServerIP)
	if err := nc.apply(info.Address, info.Prefix, info.MTU, info.DNS); err != nil {
		e.Close()
		tun.Close()
		tun.CloseAdapter()
		a.finishConnect(nil, nil, nil, info, err)
		return
	}
	if err := e.Attach(tun); err != nil {
		e.Close()
		nc.Cleanup()
		tun.Close()
		tun.CloseAdapter()
		a.finishConnect(nil, nil, nil, info, err)
		return
	}

	a.mu.Lock()
	a.engine = e
	a.tun = tun
	a.netcfg = nc
	a.info = info
	a.connecting = false
	a.mu.Unlock()

	a.logf("隧道就绪：%s", info.Address)
	a.setBusy(false)
	a.setStatus(connectedText(info))
	go a.statsLoop(e, info)
}

func connectedText(info acproto.Info) string {
	dns := make([]string, 0, len(info.DNS))
	for _, d := range info.DNS {
		dns = append(dns, d.String())
	}
	return fmt.Sprintf("已连接  %s/%d  DNS %s", info.Address, info.Prefix, strings.Join(dns, ", "))
}

func (a *application) statsLoop(e *vpn.Engine, info acproto.Info) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for range t.C {
		a.mu.Lock()
		cur := a.engine
		a.mu.Unlock()
		if cur != e {
			return
		}
		rx, tx := e.Stats()
		text := fmt.Sprintf("%s  接收 %.2f MB  发送 %.2f MB", connectedText(info), float64(rx)/(1<<20), float64(tx)/(1<<20))
		a.setStatus(text)
	}
}

func (a *application) finishConnect(e *vpn.Engine, tun *wintunTUN, nc *netcfg, info acproto.Info, err error) {
	a.mu.Lock()
	a.connecting = false
	a.mu.Unlock()
	a.setBusy(false)
	if err != nil {
		a.logf("连接失败: %v", err)
		a.setStatus("连接失败")
		walk.MsgBox(a.mw, "KeqVPN", err.Error(), walk.MsgBoxIconError)
		return
	}
	_ = e
	_ = tun
	_ = nc
	a.setStatus(connectedText(info))
}

func (a *application) teardown() {
	a.mu.Lock()
	e, tun, nc := a.engine, a.tun, a.netcfg
	a.engine, a.tun, a.netcfg = nil, nil, nil
	cancel := a.cancel
	a.cancel = nil
	a.connecting = false
	a.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if e != nil {
		a.logf("正在关闭隧道…")
		e.Close()
	}
	if nc != nil {
		nc.Cleanup()
	}
	if tun != nil {
		_ = tun.Close()
		tun.CloseAdapter()
	}
	a.setBusy(false)
	a.setStatus("未连接")
	if e != nil {
		a.logf("已断开")
	}
}

func (a *application) shutdown() {
	a.mu.Lock()
	cancel := a.cancel
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	a.teardown()
}

func (a *application) setBusy(busy bool) {
	a.mw.Synchronize(func() {
		a.serverEdit.SetEnabled(!busy)
		a.userEdit.SetEnabled(!busy)
		a.passEdit.SetEnabled(!busy)
		a.rememberBox.SetEnabled(!busy)
		a.insecureBox.SetEnabled(!busy)
		if busy {
			a.connectBtn.SetText("连接中…")
		} else {
			a.mu.Lock()
			connected := a.engine != nil
			a.mu.Unlock()
			if connected {
				a.connectBtn.SetText("断开")
			} else {
				a.connectBtn.SetText("连接")
			}
			a.connectBtn.SetEnabled(true)
		}
	})
}

func (a *application) setStatus(s string) {
	if a.mw == nil {
		return
	}
	a.mw.Synchronize(func() {
		a.statusLabel.SetText(s)
	})
}

func showFatal(msg string) {
	walk.MsgBox(nil, "KeqVPN", msg, walk.MsgBoxIconError)
}
